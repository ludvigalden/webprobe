Pre-port note dated 2026-11-15; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 30 — Browser classes

Two classes, both reached over CDP behind one driver abstraction with
capability flags:

| Class | Backend | Has | Lacks |
|---|---|---|---|
| **light** | lightpanda | DOM, JS, network events, Storage, Runtime console and exceptions, most Emulation, Accessibility (`queryAXTree`), Input dispatch, fetch routing, downloads (polled, see Classification), multi-page contexts | layout, paint: no real geometry, no real computed style, no pixel screenshots; no frame access (see Classification) |
| **full** | rendering chromium from webprobe's managed install (decision 17) | everything above plus layout, paint, screenshots | — |

Lightpanda capability facts come from its upstream source
(`lightpanda-io/browser@main`, `src/server/cdp/domains/*.zig`) as read
by the validation pass (F§2); no local binary works today.

## The a design finding hazard: faux layout (closed by the ratified class rule)

Lightpanda does not refuse layout reads. `getComputedStyle`,
`getBoundingClientRect`, and `scrollWidth` return values from a
"faux layout" / "dummy layout engine". A document that reads geometry
on light therefore gets fabricated numbers, and a green verdict over
them.

The draft analysis derived a document's class from the steps it uses
(`browser auto` = minimum class). That derivation is wrong by omission
for **opaque JS** — `eval` and JS `until` predicates — because the plan
cannot see whether the script reads layout. Under `auto` such a step
would resolve to light.

Ratified rule (2026-10-21): no `class` header resolves to **full**;
light runs only by explicit `class light`; there is no `auto`. Under
declared light the plan derives the required class over the expanded
document (both `if` branches) and refuses F or opaque steps at `vet`.
`eval` under light stays refused until a tripwire spike passes;
`init-script` is refused under light. No substitution ever; `--class
full` is the sanctioned way to run a light document on full.

**a design finding (same shape, CDP layer):** `Emulation.setEmulatedMedia`
(`emulate color-scheme= reduced-motion= media=`) is accepted and
silently ignored by lightpanda, so those properties are full-only.
Principle: an accepted CDP reply is never evidence of behaviour;
capabilities are declared from verified source facts.

## a design finding: pointer input on light (closed)

`Input.dispatchMouseEvent` hit-tests at faux-layout coordinates, so a
coordinate click can land on the wrong element. On light, `click`,
`hover`, and pointer input must use DOM-level dispatch, or those verbs
are classed full. Ratified per-verb table: plain `click`/`fill` via
`LP.clickNode`/`fillNode`; keys go to the focused element; `hover`,
coordinate forms, `button=`/`count`/modifiers are full-only. `wait
visible|hidden` is cascade-based (L3′) and light-capable; `stable` is
full-only. One lightpanda process = one context = one target held at
1.0.2, making multi-page contexts full-class then; 1.0.4 grants
additional page targets per context with per-target event routing, and
ruling 26 (2026-11-15) retired that full-only classification.

## Class rules that are ratified

- Light is leased like full (a design decision).
- Both classes are admitted by the same resource budget (decisions
  12–13, `40-lease-queue.md`).

Ratified 2026-10-21 with strawman values full 768 MiB / 1 core and
light 96 MiB / 0.25 core, re-measured 2026-11-04 from leased runs to
**full 640 MiB / 1250 mc**, **light 64 MiB / 300 mc** (worst observed
peaks: full 455 MiB / 1221 mc, light 47.3 MiB / 273 mc), raisable by a
document and replaced by learned per-document peaks. A heavy full run
(screenshots, matrix cells, many pages) would declare more, e.g.
1.5 GiB.

## Full-class browser source (decision 17)

- `webprobe browsers install` downloads a checksum-pinned build into
  webprobe's own install root: Chrome for Testing where a build exists,
  which includes linux-arm64 (this host — the earlier premise that CfT
  ships no linux-arm64 build is stale; CfT 156.0.8078.73 is pinned for
  linux-arm64 in `tools/webprobe/browsers.manifest.json` and the managed
  install uses it here); a pinned Playwright chromium build covers any
  platform without a CfT build.
- webprobe never launches from the shared Playwright `ms-playwright`
  cache, so Vista's chromium shim and peer cache deletions do not
  affect it. An explicit path override stays available; the override
  is the caller's responsibility and is still leased. An override that
  resolves (after following symlinks) into the shared Playwright
  `ms-playwright` cache is refused with an infrastructure exit, so the
  override cannot reintroduce the shared cache.
- A missing or checksum-mismatched install is an infrastructure exit,
  never a fallback to another chromium on the host.

## mTLS on full (decision 18)

The client certificate is imported into a per-run NSS database, and the
auto-select-certificate policy is written into the managed install's
own policy directory (Chrome 151 removed the CLI flag). Nothing is
written machine-wide or as root. Headless_shell ignores managed
policy, so the managed install is the full build only. The root-free
mechanism (per-run policy dir bind-mounted in a user+mount namespace)
awaits a spike; on failure the fallback options return to the user.
**Light mTLS: unsupported** (no client-cert surface in lightpanda at
any layer); `client-cert` under light is a vet refusal.

## Class rules under the derived fail-closed constraint

- No silent downgrade: a missing or broken backend is an
  infrastructure failure, never a fallback from full to light. This
  follows from the fail-closed design constraint (derived, not
  user-ratified; see `50-fail-closed.md`).
- The light default is the managed lightpanda install (1.0.4,
  manifest-pinned since ruling 24, 2026-11-15; 1.0.2 before), and the
  light declarations are recorded against the 1.0.4 identity (a user answer ruled
  2026-11-05: switch now). The nightly at
  `/mnt/devbox/bin/lightpanda` (1.0.0-nightly.6736+63665f81) is an
  explicit `--light-binary` override only — unverified, so an
  overriding run declares `unverified-browser-identity` and runs the
  conservative set. It is invoked by full path because
  `<home>/.local/bin/lightpanda` (0.3.3) shadows it on PATH.

## Engine axis (re-decided 2026-11-03; naming 2026-11-08)

Pinned Firefox and WebKit builds join the managed engines, installed
beside chromium under their own manifest kinds (`firefox`, `webkit`)
and selected beside the class: `--engine chromium|firefox|webkit`,
default `chromium`, mirroring `--variant` (`WEBPROBE_ENGINE`). Engines
are full-class renderers, so an engine leases with the full class's
reservation and the light engine stays lightpanda alone — any other
engine spelling under class light is the vet refusal
`engine-under-light`. The schema `class` header stays class-only; an
engine is a command-line selection, never a document declaration.

Pin source (decided 2026-11-08): the playwright CDN pinned builds —
Firefox build 1572 (browserVersion 159.0) and WebKit build 2388 (the
binary's own headless version channel prints WPE WebKit 2.55.0, which
is the recorded pin) — checksum-pinned like every manifest entry, with
licensing (MPL-2.0 Firefox; WebKit LGPL/BSD family; playwright build
scripts Apache-2.0) recorded in the manifest provenance. No macos
webkit pin exists: playwright overrides the mac revision with
macOS-version-specific zips whose browserVersion publishes no
recordable fact; the pin lands when a fact does. Runpack tier `lazy`.

Each engine carries its own capability declaration in
`pkg/rs/driver/src/declare.rs` — data, recorded from driver facts,
never probed — with a conservative set per engine. Until an engine's
facts are recorded its declaration is all-`No` (recorded absent
verification, not absent capability), and a step needing any capability
is the vet refusal `engine-lacks-capability`, naming engine and
capability: an engine document fails closed rather than running on
unverified capabilities. The driver surface that turns facts on is the
driver story's (the issue); lease, budget and fail-closed semantics are
unchanged.

## Classification (ratified, a design finding applied)

Extraction, counting, navigation, state waits, response/cookie/console
inspection are light-capable. Also light (source-verified): `upload`,
`viewport`, `emulate touch= javascript= locale= timezone=`, and — ruled
2026-11-15 (ruling 25), re-probed at 1.0.4 — `download`, with a
declared limitation: lightpanda 1.0.4 lands byte-exact files via
`Browser.setDownloadBehavior` but emits no CDP download events, so the
driver polls the sink for the file's appearance and a stable size; a
server Content-Disposition filename wins over the link's `download`
attribute (which full honours — without the header the attribute names
the file on both classes; drive row exec-download-light, 2026-11-15).
The named refusal `downloads-unsupported-under-light` is retired (its
guard stays armed for a future revision that drops downloads).
`route` is light too (ruled 2026-11-15, ruling 27): the driver's own
router shape (Fetch.enable patterns, requestPaused answered by
fail/fulfill/continue) was re-probed at 1.0.4 with exact full-class
fidelity 5/5 in every mode, superseding the 2026-11-04
"intercepts nothing" record made through a different shape; the light
declaration carries FetchRouting `Yes`. Multi-page contexts are light
(ruled 2026-11-15, ruling 26): 1.0.4 grants a second concurrent
target in one browser context with per-target event routing
(console, frameNavigated on the owning session, 5/5), so
MultiPageContext `Yes` and the `light-cardinality` refusal is retired
(its guard stays armed). Full only: computed style and geometry,
screenshots, pixel analysis, CLS, `emulate
color-scheme/reduced-motion/media` (a design finding), `hover`, `client-cert`.
`in-frame` is full-only (ruled 2026-11-09): lightpanda exposes no
`contentDocument`, so frame-scoped locators refuse under light by name
(`in-frame-unsupported-under-light`). Role/label locators over
`queryAXTree` are light-verified: the cross-class divergence spike
(S8, 2026-11-06) found zero resolution differences on the journey
locator set through the product matcher, and the class table declares
AxTree L (Yes) for light, recorded against 1.0.4 (the locator diff
re-ran with zero gate differences on 2026-11-15).

`goto` on an HTTP error status fails in both classes (ruled 2026-11-09,
one cross-class contract): exit 3 `navigation-failed`. Light observes
the status through the page's own same-origin re-fetch of its settled
URL; an unobservable status fails rather than passes. A locator that
does not parse after template interpolation is a named run-time
refusal at exit 3 (`locator-unparseable`), never exit-4 infra.

The `har #true` header (ruled 2026-11-10, the story leftovers wave) is
class-agnostic evidence, not a verb: it needs `network-events`, which
both classes declare (light's Yes is recorded against 1.0.4 — the
load burst and a post-load fetch both report, and `responseReceived`
answers), so both classes capture; the engines that declare no
`network-events` refuse the header at vet by name.
