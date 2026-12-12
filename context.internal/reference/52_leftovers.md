# Leftovers and their decisions

Recorded 2026-12-09, after the loam prerequisites of
`50_loam_prerequisites.md`; brought to the state of 2026-12-10, after the
round-2 follow-ups of item 3 and the drive run of item 4, and to the state of
2026-12-12, after round 3. Each item names the decision, the reason,
what would reopen it and where it is deferred. "loam's §3.7" is the
fetcher section of loam's proposal: a fetcher's `impl webprobe
class=light` runs a `probe` that is `purpose extract`, with `goto`,
`wait … attached` and `html`; no assertion, no input. Wider reads
(`text`, `list`, `attr`) are also light-safe.

## 1. Light-class gaps

lightpanda is the light engine. Each gap below is a refusal at vet
(`full-only-under-light`, `popups-unsupported-under-light`) or a
declared limitation, never a silent difference. A document that needs
one runs `class full`. Users learn the gaps from `browser_classes.md`
and `light_class_preference.md` in the usage module.

| Item | Decision | Reason | Reopens when |
|---|---|---|---|
| CSP violation events | Document as a limitation. Not needed for loam. | The light engine emits no CSP events (`CspEvents` is `No`). `guard csp-violation=fail` is refused at vet; the default `warn` runs and prints an unobservable limit. A §3.7 fetcher asserts nothing and sets no guard, so it runs unchanged. | A fetcher must fail on a violation, or a pinned lightpanda emits the events and a recorded probe shows it. |
| Popups | Document as a limitation. Not needed for loam. | The engine announces no target for a page its opener creates, so no popup can be bound. A `popup` block is refused; a popup no block wraps is unseen, and every light run declares `popups-unobservable-on-light`. A fetcher reads the page it navigates to and follows no window-opening link. | A site's content is reachable only through a popup, or lightpanda announces opener-created targets. |
| Service workers | Document as a limitation. Not needed for loam. | `navigator.serviceWorker` is absent and no ServiceWorker domain exists (`SwRegister` and `SwBlock` are `No`, recorded against 1.0.4 and 1.0.7). The `service-workers` context option is refused under light. A page that works without a worker renders the same; one that needs a worker to render is a `class full` fetcher. Net meters do not count worker traffic on either class (`51_result_contract.md`). | A fetched site renders blank on light because of a worker, or lightpanda gains a ServiceWorker domain. |
| Hover | Document as a limitation. Not needed for loam. | `Input.dispatchMouseEvent` hit-tests at stand-in coordinates, so `hover`, `tap`, `wheel`, `mouse-path` and coordinate forms are refused under light. Plain `click` and `fill` dispatch to the DOM node and work. §3.7's fetcher needs only navigation, waits and reads. | A fetched site shows its content only after a hover and no click or URL reaches it, or lightpanda lays out for real. |

Nothing in §3.7 needs a light-class gap closed, so no implementation PR
is requested. A fetcher that meets one of the cases above declares
`class full` and pays the full reservation (`40_lease_queue.md`).

User-facing statement: `browser_classes.md` lists CSP and service
workers beside the other light refusals; `light_class_preference.md`
lists all four under "Escalate to full".

## 2. Licence of the regenerated reader

Done. The owner chose Apache-2.0 (#63), the workspace declares it, and
a full `kdlith gen` regeneration builds. The reader was regenerated whole
in #86 (item 3 e).

## 3. Round-2 follow-ups, each to its own PR

| | Item | Decision | Deferred to |
|---|---|---|---|
| a | A numeric secret stays in clear in the run tree's `run.json` meters | Done | Merged in #55 |
| b | `${ns.list}` as a list operand fails at run time while vet accepts it | Done | Merged in #84 |
| c | The session parser accepts mistyped `init` fields, a non-boolean `set` secret and `«»` in command ids | Done | Merged in #85 |
| d | `session/deadline-provider.ndjson` flakes under load (a 400 ms margin) | Not reproduced: 30 of 30 runs of `relmap test --case webprobe.fixtures::session/deadline-provider.ndjson` passed on 2026-12-12, at a load average of 10 to 13, with the drive lane running beside them. No change. | Reopens on a recorded failure |
| e | A full `kdlith gen` regeneration of `pkg/rs/webprobe-kdl` is blocked by drift: licence (item 2), manifest version, packaging, rustfmt | Done. The crate is regenerated whole, and the `webprobe.reader` action fails on drift and regenerates on `relmap fix`. | Merged in #86 |
| f | WebKit cannot run in the cloud bootstrap | Defer. devenv#129 added `libevent-2.1.so.7`, so the build installs. Every page then times out at `Runtime.enable`, because `libGLESv2.so.2` is missing, so the 22 WebKit rows fail. | ludvigalden/devenv#165; reopens when the library is installed |
| g | The workspace pinned `serde =1.0.229`, a yanked release | Done | The workspace pins kdlith v0.6.1 and `serde =1.0.230` |
| h | Cold `vet` on WASI takes 500 ms (median) against the 150 ms target | Accept. Re-measured on 2026-12-12: about 280 ms on a quiet host, and about 195 ms when the host runs the module on V8's baseline tier (`--liftoff-only`). LTO was slower. Figures and method: `50_loam_prerequisites.md`, W3. | loam measures a cold `vet` on its path as blocking, or a warm-host figure is wanted |

## 4. Round-1 PR leftovers

Each was recorded in a PR body as not done, not covered or open.

| Item (PR) | Decision | Reason | Reopens when |
|---|---|---|---|
| List accumulation across loop iterations (W9, declared deferred) | Done | Merged in #50 | n/a |
| lightpanda 1.0.7 asset digests not cross-checked with the release API, which answered 403 (#44) | Defer | The pinned sha256s were computed over the downloaded assets and the sizes match; the manifest provenance says the cross-check is open. | The next pin bump, or a session that can read the release API |
| The youtube.com crash on 1.0.4 is a note, not a row (#44) | Defer | No drive row reaches the network. | Re-check by hand on the next pin bump |
| Service-worker identity on chromium is "unverified until the drive lane records it" (#33; the rows ran in #42) | Defer the wording | The full drive lane has run once, on a cloud host with managed browsers, as recorded in #57: 489 of 513 rows pass, the 22 WebKit rows are not run, and `drive-unknown-light` is elided. That record does not name `exec-identity-full`, the row that asserts the service worker's user agent and language, and no run result is committed. The authoring host has no managed browser and has not run the lane, so `browser_classes.md` keeps its sentence. | A drive run whose result names `exec-identity-full` as passing; then edit the sentence |
| Jar clearing on `reset` is documented as verified on full only (#29) | Defer | The light rows were added in #29 but not run on the authoring host; the round-2 drive run (above) does not name them either. | A drive run result that names `session-reset-isolation-light` |
| A non-null session-summary `browser`, and an unwritable state directory, are untested (#31) | Defer | The session lane has no managed install; the suite runs as root. | A lane with a browser, or a non-root harness |
| The lease-unsupported path and the macOS branch are unexercised (#25) | Defer | The harness cannot drop cgroup delegation; the macOS branch is cfg-only and uncompiled here. | A macOS host, or a harness that withdraws delegation |
| The WASI vet runner uses a lexical filesystem that claims to resolve links (#32) | Accept | Sound only because the corpus holds no symlinks; its README says so. | A symlink enters the corpus |
| A multi-line secret straddling the 256 KiB `logs/browser.log` cap has no fixture (#40) | Defer | Reasoned from the code (`tail` and `cut`); needs a log over 256 KiB. | The next change to `browser_log.rs` |
| The removal path of a session document that cannot be redacted has no fixture (#45) | Defer | No input makes the redaction fail. | A redaction that can fail |
| `session-cancel-provider-full` fails alone and passes inside `relmap test` (#45) | Done | The row now sends its cancel when the `provider_call` event appears (`cancel_on=provider_call`), not after a delay; merged in #57. | n/a |
| The binary wrote a root-anchored read copy of stdin, `.webprobe-input-<run>.kdl` (#45) | Done | Removed in #47. | n/a |
| The full vet corpus ran only natively; the WASI runner held 20 library cases (#30) | Done | The whole corpus runs natively and on WASI since #51. | n/a |
| The session wire had no published contract (`50_loam_prerequisites.md`) | Done | Published and held to the fixtures in #52. | n/a |
| Drive rows written but not run on the authoring host: #24, #26 (extract rows), #27, #28, #29, #33 (`exec-proxy-full`) | Done, except WebKit | Round 2 ran them on a cloud host, as recorded in #57: 489 of 513 rows passed. Since round 3 (#83), `relmap test --with browser` provisions the managed chromium, headless-shell, firefox, webkit and lightpanda builds itself through `webprobe.browsers`. The lane ran on 2026-12-12 on a cloud host: 515 of 538 rows passed. The 22 WebKit rows fail at `Runtime.enable` for a missing system library (ludvigalden/devenv#165), and `drive-unknown-light` is elided. `exec-cert-mtls-busy-full` passes only where two full leases fit at once; it failed under a load average of 10 to 13 (#82). | A host with `libGLESv2.so.2`, for the WebKit rows |

## 5. Not decided here

Items of `50_loam_prerequisites.md` that belong to
other repositories (ctxmod effect drivers, relmap serving
`wasm.wasmtime`, the loam repository itself) are not recorded here.
