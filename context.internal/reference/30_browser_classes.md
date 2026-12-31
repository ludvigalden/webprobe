# Browser classes

The consumer module's `browser_classes.md` states the class rule, the
per-step classification and the resolution chain. This page records
why the rule has the shape it has and how capabilities are maintained.

## Why there is no automatic class

The light engine, lightpanda, does not refuse layout reads.
`getComputedStyle`, `getBoundingClientRect` and `scrollWidth` answer
from a stand-in layout, so a geometry check on light would pass or
fail on made-up numbers. Deriving a document's class from the steps it
uses fails for opaque script — `eval` and JavaScript `until`
predicates — because the plan cannot see whether the script reads
layout, and such a step would resolve to light.

Hence: no `class` header resolves to full; light runs only by explicit
`class light`; there is no `auto`. Under declared light the plan
derives the required class over the expanded document (both `if`
branches) and refuses anything that needs layout, paint or real input
coordinates at vet. `eval` under light runs inside the layout-API
tripwire (`pkg/rs/driver/src/tripwire.rs`); `init-script` stays
refused under light, because its effects cannot be seen.

The same shape recurs at the CDP layer: lightpanda accepts
`Emulation.setEmulatedMedia` (color scheme, reduced motion, media
type) and silently ignores it. The principle is that **an accepted CDP
reply is never evidence of behavior**.

Pointer input follows from the same fact: `Input.dispatchMouseEvent`
hit-tests at stand-in coordinates, so a coordinate click can land on
the wrong element. On light, plain `click` and `fill` dispatch to the
DOM node (lightpanda's own `LP.clickNode` / `LP.fillNode`, vendored in
`pkg/rs/driver/protocol/lightpanda.json`), keys go to the focused
element, and hover, coordinate forms and clicks with buttons, counts
or modifiers are full-only.

## Capabilities are declared data

`pkg/rs/plan/src/declare.rs` holds one capability declaration per
backend — `FULL`, `LIGHT`, `FIREFOX`, `WEBKIT` — and a conservative
set for each; they live with the plan so vet judges against them
without the native driver, which re-exports them and keeps a binary's
identity (`pkg/rs/driver/src/declare.rs`). A declaration is recorded from facts the driver has
verified on a pinned build, never probed at run time, and it follows
the binary, never the class declared for it.

- `VERIFIED` maps each pinned version to the declaration recorded
  against it, and the name it prints as: lightpanda `1.0.7`, Chrome for Testing `156.0.8078.73`,
  Firefox `159.0`, WPE WebKit `2.55.0`.
- An override binary (`--browser-path`, `--light-binary`) whose
  `--version` names no verified version runs on the conservative set
  and declares `unverified-browser-identity`.
- An engine capability not yet verified is `No`: recorded absent
  verification, not absent capability. A step that needs it is the
  vet refusal `engine-lacks-capability`, so an engine document fails
  closed rather than running on unverified capabilities.
- A retired refusal keeps its plan guard armed: when a later
  lightpanda gained downloads, multi-page contexts and fetch routing,
  the declaration moved to `Yes` and the refusals stopped firing, but
  the guard still refuses if a future declaration drops them.

Turning a capability on is a driver change plus a declaration change
against a named version, with the fixture or drive case that proves
it.

## Light-class facts worth knowing

- Downloads land byte-exact through `Browser.setDownloadBehavior`, but
  lightpanda emits no download events, so the driver polls the sink
  for the file's appearance and a stable size. A server
  `Content-Disposition` filename wins over the link's `download`
  attribute on light; full honors the attribute.
- lightpanda exposes no `contentDocument`, so frame-scoped locators
  refuse under light (`in-frame-unsupported-under-light`), and it
  announces no target for a page its opener creates, so popups are
  full-only.
- `goto` on an HTTP error status fails `navigation-failed` (3) on both
  classes. Light observes the status by re-fetching the settled URL
  from the page, same-origin; a status it cannot observe fails rather
  than passes.
- `identity` and `proxy` were declared on light from a raw CDP probe
  of 2026-12-09 against 1.0.4 and 1.0.7. `Emulation.setUserAgentOverride`
  on the page session changes the navigator and the request headers,
  and lasts until its context is disposed, not only for its page; a
  user agent containing "Mozilla" (any case) is answered `ok` and
  ignored, matching the `--user-agent` flag's documented ban. Hence
  the vet refusal `identity-impersonation-under-light` and the
  driver's read-back of `navigator.userAgent` and `navigator.language`
  after every override. `Browser.getVersion` names a chromium agent
  lightpanda never sends, so a language-only identity sends the agent
  the page reads. No worker target is announced and a dedicated
  worker's script is never fetched, so pages are the whole coverage.
- The light proxy is `serve --http-proxy http://host:port`; credentials
  answer `Fetch.authRequired` (source `Proxy`), never userinfo or
  `--proxy-bearer-token` on argv. The bypass is libcurl's `NO_PROXY`
  in the browser's environment: recorded to bypass were a hostname
  (suffix match, subdomains included), `.domain` (the domain too),
  `*`, an IPv4 CIDR, `::1` and `::1/128`; a literal `*.domain` and a
  bracketed `[::1]` bypassed nothing, so `*.d` is passed as `.d` and
  brackets are dropped (`pkg/rs/plan/src/no_proxy.rs`). Without
  `NO_PROXY` even loopback went through the proxy, so loopback is
  always added. An `https://` proxy has no recorded probe and is
  refused.
- The time zone is declared on light from 1.0.7: `serve
  --cdp-allow-timezone-override` lets `Emulation.setTimezoneOverride`
  change what the page's `Intl` and `Date` read (without the flag the
  call is answered and ignored, and a build older than the flag refuses
  to start on it). Only a managed or served build, whose identity is
  named before the launch, gets the flag; an override is probed beside
  its launch, so the driver refuses a zone on it. The zone is one per
  process, so the driver moves it to the current page's own zone
  whenever a page becomes current (an empty zone id restores the
  browser's own), and `exec-timezone-light` reads it back per page and
  per context through `Intl.DateTimeFormat().resolvedOptions()`. The
  locale override still changes nothing and `setScriptExecutionDisabled`
  is still refused, so `locale=` and `javascript=` stay full-only.
- The pin moved from 1.0.4 to 1.0.7 because 1.0.4 crashed on
  youtube.com during practice runs on real sites (2026-12) and 1.0.7
  did not. That is a real-site observation, not a fixture: no drive row
  reaches the network, so re-check it by hand on the next pin bump.
- Role and label locators over `queryAXTree` resolve identically on
  both classes; the locator matching itself runs in Rust
  (`pkg/rs/plan/src/locator.rs`, `pkg/rs/driver/src/ax.rs`).

## Where chromium's requests are held

A page's session pauses what its document asks for, and no more: a shared or a
service worker, a frame of another site as it goes, a page as it closes and a
window nobody attached to are out of its reach. So a second `Fetch.enable`
stands on the browser's own session (`Workers::hold_back`), which was seen on
156 to hold all of these, a service worker's script and `<link rel=prerender>`
included. It judges by the same rules, after the page's session has let a
request go. Three things were learned on the way:

- Chromium decides whether requests can be paused as a page or worker starts.
  Enabled on a worker's own session, it came too late now and then, and the
  worker's requests went out with nothing said. So the browser's session has it
  on, with a pattern that matches nothing, before the first page opens.
- No WebSocket, WebTransport or page loaded ahead by speculation rules is
  paused on any session; a route that was to hold one fails the run.
- `external=block` and `expect-no-request` still listen on the sessions of
  pages and workers. Hearing through the browser's session too would pause
  every request of a run twice and need each request's page worked out.

`Target.closeTarget` is answered and forgotten now and then when it comes just
as the page moves to another document; the context's disposal then never
answers. `close_left` asks whether the page is gone and closes it again.

## Managed installs

`tools/webprobe/browsers.manifest.json` pins every build by URL and
sha256: Chrome for Testing (full and headless shell) for linux and
macOS, the lightpanda release, and the playwright CDN builds of
Firefox (build 1572) and WebKit (build 2388, Linux only — no macOS
WebKit build publishes a version that could be recorded). Licensing
and known limitations — the pinned WebKit build never commits an https
navigation to iana.org, suspected WPE TLS behavior — are recorded in
the manifest provenance and the declaration notes. A missing or
mismatched install is an infrastructure exit, never a fallback to
another browser on the host.

## Served builds

A host with relmap keeps one copy of each pinned build, in relmap's
store, instead of one per program that downloads it. webprobe's build
generates a carried library from the manifest (`build.rs`, one tool
per kind and one recipe per pin, the pin's `url`, `sha256` and `size`
as `fetch`, `sha256` and `bytes`; the binary's place in the tree from
`browsers/layout.rs`, which the install reads too) and embeds it; the
`served` source (`browsers/served.rs`) hands it to `relmap tools path
--json --library -`. The manifest stays the one place the pins live:
the install suite's `relmap-library` case fails when the library and
the committed manifest disagree on any pin. The library declares no
version probe: serving never runs one, and a served build's identity,
and with it the capability declaration recorded for its version, rests
on its download's digest, checked against the manifest's pin for the
platform, not on what the binary prints.

The order is override, served, managed. Taken with relmap's design
(`relmap` `context.internal/reference/serving/`, open question 9) and
open for the owner to rule:

- served comes before managed whenever relmap is found;
- no variable chooses the source: `RELMAP_BIN` only says which relmap,
  and one that is empty, relative or names no executable is refused,
  never read as "no relmap"; relmap's exit 3 is
  `browser-served-refused`, never the managed install in its place;
- a served build gets no per-run policy (client certificates, forced
  extensions): the policy is realized inside the managed install's
  version directory, and relmap's store entry is checked on every serve
  and never written by webprobe, so both are refused with
  `policy-write-refused`, as on an override.

relmap's executable names cannot hold the spaces of the macOS chromium
app bundle's binary, so those two pins are left out of the library
(named in it as not served) and class full on macOS resolves the
managed install whether or not relmap is found. The request to relmap
is the second product site, after the NSS provisioning helpers, that
starts a process outside the lease's launch; both run before the lease,
while no grant exists (the lease suite's structural check pins both by
path).
