// One-off capture of the real portal sign-in journey's four DOM states.
//
// Boots the portal checkout's own Miniflare stack host, seeds one
// organisation with a member account, then drives the real portal with
// playwright-core through the sign-in journey exactly as the corpus
// journey does — signed-out form, code sent, wrong code, signed in —
// and saves document.documentElement.outerHTML per state plus the
// computed notes that prove each captured state is the real one.
//
// The capture runs once; its artifacts are committed fixture data. The
// pages are replayed under both browser classes by the cross-class
// locator diff in the cdp spike tool.
//
// usage: node capture.mjs <portal-checkout> <out-dir> <node-modules-dir>
//   portal-checkout: the portal repo root (holds gen/miniflare/stack.json)
//   node-modules-dir: a directory whose node_modules holds playwright-core
//   PLAYWRIGHT_CHROMIUM: overrides the chromium executable path

import { spawn } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const [root, outDir, nodeRoot] = process.argv.slice(2);
if (!root || !outDir || !nodeRoot) {
  console.error("usage: node capture.mjs <portal-checkout> <out-dir> <node-modules-dir>");
  process.exit(2);
}

const require = createRequire(path.join(nodeRoot, "package.json"));
const { chromium } = require("playwright-core");

const started = Date.now();
const PORTAL = "http://localhost:8789";
const ORG = "org_0192f3a0-0000-7000-8000-00000000a003";
const ORG_NAME = "Södra båtklubb";
const ACCOUNT = "acct_0192f3a0-0000-7000-8000-00000000a003";
const ROLE = "role_0192f3a0-0000-7000-8000-00000000a003";
const EMAIL = "member@sodra.example";
const CHROMIUM =
  process.env.PLAYWRIGHT_CHROMIUM ||
  path.join(process.env.HOME, ".cache/ms-playwright/chromium-1248/chrome-linux-arm64/chrome");

const notes = {};
function fail(why) {
  console.error(`capture: ${why}`);
  process.exitCode = 1;
}

// --- the stack host ---------------------------------------------------------

const tmp = path.join(outDir, "journey-tmp");
rmSync(tmp, { recursive: true, force: true });
mkdirSync(tmp, { recursive: true });
const host = spawn(
  "node",
  [
    path.join(root, "gen/fixtures/stack-host.mjs"),
    path.join(root, "gen/miniflare/stack.json"),
    path.join(root, "gen/fixtures/migration-plan.json"),
  ],
  { cwd: root, env: { ...process.env, TMPDIR: tmp }, stdio: ["pipe", "pipe", "pipe"] },
);
const hostLog = [];
host.stderr.on("data", (chunk) => hostLog.push(String(chunk)));
const waiting = [];
const events = [];
createInterface({ input: host.stdout }).on("line", (line) => {
  const event = JSON.parse(line);
  const waiter = waiting.findIndex((w) => w.wanted === event.event);
  if (waiter === -1) {
    events.push(event);
  } else {
    waiting.splice(waiter, 1)[0].resolve(event);
  }
});
function next(wanted, timeoutMs = 60_000) {
  const queued = events.findIndex((e) => e.event === wanted || e.event === "failed");
  if (queued !== -1) return Promise.resolve(events.splice(queued, 1)[0]);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out waiting for ${wanted}`)), timeoutMs);
    waiting.push({ wanted, resolve: (e) => (clearTimeout(timer), resolve(e)) });
  });
}
function ask(message, reply) {
  host.stdin.write(`${JSON.stringify(message)}\n`);
  return next(reply);
}

let browser;
try {
  const migrated = await next("migrated");
  const checked = await next("checked");
  if (migrated.applied <= 0 || !checked.workers.every((w) => w.ok)) {
    fail(`the stack came up wrong: ${JSON.stringify(checked.workers).slice(0, 200)}`);
    throw new Error("unhealthy stack");
  }

  await ask(
    {
      event: "seed",
      worker: "portal-staging-services-access",
      binding: "DB",
      orgs: [
        {
          id: ORG,
          name: ORG_NAME,
          entitlements: ["desk"],
          accounts: [{ id: ACCOUNT, email: EMAIL }],
          roles: [{ id: ROLE, accountId: ACCOUNT, role: "member" }],
        },
      ],
    },
    "seeded",
  );

  // --- the browser ---------------------------------------------------------

  browser = await chromium.launch({ executablePath: CHROMIUM, headless: true });
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();

  // State 1: the signed-out form.
  await page.goto(`${PORTAL}/`, { waitUntil: "networkidle" });
  notes["signed-out"] = await page.evaluate(() => ({
    lang: document.documentElement.lang,
    title: document.title,
    stylesheets: document.styleSheets.length,
    heading: document.querySelector("h1")?.textContent,
    labelText: document.querySelector("label[for=sign-in-email]")?.textContent,
    inputType: document.querySelector("input[name=email]")?.type,
    buttonText: document.querySelector("button[type=submit]")?.textContent,
  }));
  await write(page, outDir, "signed-out");

  // State 2: the code was sent — the email field is replaced by the
  // code field and the neutral status notice renders.
  await page.getByLabel("E-postadress").fill(EMAIL);
  await page.getByRole("button", { name: "Skicka kod" }).click();
  await page.getByLabel("Engångskod").waitFor({ state: "visible" });
  notes["code-sent"] = {
    status: await page.getByRole("status").textContent(),
    codeFieldType: await page
      .getByLabel("Engångskod")
      .evaluate((el) => el.getAttribute("type")),
  };
  await write(page, outDir, "code-sent");

  // The real one-time code, read from the local delivery capture.
  let delivered;
  let lastReply = null;
  for (let attempt = 0; attempt < 20 && delivered === undefined; attempt += 1) {
    const reply = await ask({ event: "email" }, "emails");
    lastReply = reply;
    delivered = reply.emails.find((email) => email.to === EMAIL);
    if (delivered === undefined) await new Promise((resolve) => setTimeout(resolve, 250));
  }
  // The one-time code, read from the local delivery capture. The body's
  // phrasing is the notify worker's to change, so only the code's own
  // shape — eight consecutive digits — is matched.
  const code = delivered?.text?.match(/(?<!\d)(\d{8})(?!\d)/)?.[1];
  if (code === undefined) {
    fail(
      `the one-time code never arrived in the local capture; last reply: ${JSON.stringify(lastReply).slice(0, 500)}`,
    );
    throw new Error("no code");
  }

  // State 3: a wrong code is refused with a rendered alert.
  const wrong = code === "00000000" ? "11111111" : "00000000";
  await page.getByLabel("Engångskod").fill(wrong);
  await page.getByRole("button", { name: "Logga in" }).click();
  await page.getByRole("alert").waitFor({ state: "visible" });
  notes["wrong-code"] = {
    alert: await page.getByRole("alert").textContent(),
    alertColor: await page
      .getByRole("alert")
      .evaluate((el) => getComputedStyle(el).color),
  };
  await write(page, outDir, "wrong-code");

  // State 4: the delivered code signs in.
  await page.getByLabel("Engångskod").fill(code);
  await page.getByRole("button", { name: "Logga in" }).click();
  await page.getByRole("heading", { name: "Du är inloggad" }).waitFor({ state: "visible" });
  notes["signed-in"] = await page.evaluate(() => ({
    heading: document.querySelector("h1")?.textContent,
    organisation: document.querySelector("[data-testid=viewer-organisation]")?.textContent,
    roles: document.querySelector("[data-testid=viewer-roles]")?.textContent,
    signInFormGone: document.querySelector("input[name=email], input[name=code]") === null,
  }));
  await write(page, outDir, "signed-in");
} catch (error) {
  fail(String(error?.stack ?? error));
} finally {
  await browser?.close();
  host.stdin.end();
  await new Promise((resolve) => host.on("exit", resolve));
  rmSync(tmp, { recursive: true, force: true });
  if (process.exitCode !== 1) {
    writeFileSync(path.join(outDir, "states.json"), `${JSON.stringify(notes, null, 2)}\n`);
    console.log(`capture: four states captured in ${Date.now() - started} ms`);
  } else {
    console.error(hostLog.join("").slice(-3000));
  }
}

async function write(page, dir, state) {
  const html = await page.evaluate(() => document.documentElement.outerHTML);
  writeFileSync(path.join(dir, `${state}.html`), `${html}\n`);
  console.log(`capture: ${state} (${html.length} bytes)`);
}
