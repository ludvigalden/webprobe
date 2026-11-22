Pre-port note dated 2026-10-21; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 60 — Corpus sources

Where the browser tests that webprobe is designed against live. Counts
are scope-dependent: always cite them with the scope used (a design finding).
Full inventory: `an uncommitted work record`.

| Repo | Path | What |
|---|---|---|
| MBK | `the MBK checkout` | 118 `an uncommitted work record` work tests (46 drive a browser) plus probe scripts under `an uncommitted work record`. Harness: `an uncommitted work record` (fail-closed preconditions and `open()` contract). Step-named failure records: `an uncommitted work record`. Grant wrapper example: `an uncommitted work record`. |
| FQ | `the FQ checkout` | `infra/test-inbox/{signin-check,content-check}.js` (Cloudflare-inbox OTP sign-in), `an uncommitted work record` (Wayback scrape and screenshots; fails open), per-issue harnesses under the issue/the issue artifacts. |
| Skerry | `the Skerry checkout` (not under ludvigalden) | 13 journey suites under `an uncommitted work record`: `journey.mjs`, `granted.mjs` (canonical keeper-process grant pattern, e.g. `the epic/stories/the story/issues/the issue/journey/`), pinned `package.json`, `evidence/`. |
| Devbox | `the Devbox checkout` | Playwright suites `spa-e2e/tests/*.spec.ts` and `apps/devboxweb/e2e/tests/*.pw.ts` (mTLS, SPA over mTLS, WebAuthn endpoints, CSP/wasm, QUIC client cert), extension runners under `apps/devboxweb/e2e/chromext/`. Does not use leases. |

The corpus lives in gitignored `an uncommitted work record` trees of those repos; read it
in place, never copy it into webprobe's committed surface.

## Vista sources (inspiration only; Vista is being archived)

| Path (under `the Vista checkout`) | Use |
|---|---|
| `tools/vista-browser/` | lease/queue semantics (`40-lease-queue.md`) |
| `tools/vista-capture/src/methods/interact-verbs.ts` | step grammar: 8 verbs, wait states, `testid=`/`slot=`/`css=` selectors with `~n`, capture scopes incl. `rect=` |
| `pkg/es/testing/` | matrix, states, grant-derived port, measure, focus-address grammar |
| `pre-port context tree`, `pre-port context tree` | lightpanda-first escalation, rendering-model detection |
| `pre-port context tree` | host facts (headless `document.hasFocus()` is true; `pgrep chromium` is blind to `headless_shell`) |

Story 1 Part A mapped each of these with a disposition (reimplement,
inspire, ignore; ratified 2026-10-21): `an uncommitted work record`.
The per-test coverage audit (34 tests) is
`an uncommitted work record`.

Counts as of 2026-10-21 (scope stated): 226 `waitForTimeout(` over
`MBK/an uncommitted work record; 277 `getByRole(`+`getByLabel(` over the 13
Skerry `journey.mjs`; 434 `readFileSync(`+`readdirSync(` in 102 files
over `MBK/an uncommitted work record; 17 `event:"query"` in 10 Skerry
journeys.
