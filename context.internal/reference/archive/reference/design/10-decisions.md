Pre-port note dated 2026-11-15; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 10 — Decisions

Two ratification events:

- **2026-10-20** — the intent's user rulings
  (`an uncommitted work record`, Part 2 §2).
- **2026-10-21** — the design gate: the user ratified the whole Story 1
  design with every recommended option
  (`an uncommitted work record`;
  package `an uncommitted work record`).
  Ratified means binding for implementation; a change is a deliberate
  re-decision, not a drift.
- **2026-11-03** — tecken-derived feature rulings
  (`an uncommitted work record`),
  adopting the tecken-probing analysis
  (`an uncommitted work record`)
  into v1. Nothing is deferred past v1.
- **2026-11-09** — end-of-epic ruling round: six campaign-routed
  decision packets, all ruled with the recommended option
  (`an uncommitted work record`,
  RULINGS section; landed 2026-11-10, commits `90bb1b2`..`1d45b68`).
- **2026-11-10** — the story leftovers wave: the user reversed the story "v1
  ships no HAR file" deferral — HAR ships
  (`an uncommitted work record`).

Anything not listed as ratified or under "Open" is not a decision.

## Ratified — intent rulings (2026-10-20)

| ID | Decision | Consequence |
|---|---|---|
| Location | webprobe is a standalone repo at `the webprobe checkout`; kdlith is its only first-party dependency | Overrides A§6 (`Vista/tools/vbrowse`). Inherited Vista logic is reimplemented here. |
| Inspiration-only | `vista-browser` (lease/queue) and `vista-capture` interact verbs are inspiration, not dependencies | A§4.4's subprocess call to `vista-browser` is void. |
| a design decision | Fixed-time waits are capped and reasoned: `wait-at-least <ms> reason="…"`, hard cap, mandatory reason, counted and listed as an elision in the run summary | Deterministic alternatives (network-idle with quiet window, animations-settled, bounded `retry-until`) are part of the vocabulary. Cap value: decision 19. |
| a design decision | Lease everything: the light class is leased and queued like full; no browser process starts without a live lease | Overrides A§5 a design decision ("unleased for MVP"). The queue must be webprobe-owned. |
| a design decision | Devbox scope is v1: mTLS client certificates, persistent contexts, extension loading, service workers, `ignore-https-errors` | Overrides A§5 a design decision. mTLS wiring for full: decision 18. |
| Consumers | MBK, FQ, Skerry (the user-confirmed corpus); Devbox enters through a design decision. Product behaviour stays in consumers: no built-in providers, no product data in webprobe | The provider mechanism is a design decision, ratified at the 2026-10-21 design gate: one wire format, two transports (JS session callback plus a consumer-owned subprocess provider). |
| 9 — Vista inspiration-only | Vista is not a consumer; it is being archived and is a frozen inspiration source | No migration path for Vista's tests; no compatibility with vista-capture's region-address / `repro` formats; its grammar is borrowed only on its own merits. Closes an open question. |
| 10 — Dev profile | webprobe's own dev profile lives at `pre-port context tree` (the context tool), not `context.internal/` | The `-local` suffix avoids project-name shadowing. Closes an open question residue. |
| 11 — Supersedes vista-browser | webprobe's lease/queue is the sole host-wide browser arbiter for both classes; how many browsers it admits is set by the resource budget (decisions 12–13), not a fixed count; vista-browser is retired | No coexistence mechanism with Vista's ledger or grants is designed. Closes an open question. Where the ledger lives on disk is a Story 1 detail. |
| Profiles | Committed ctxmod module with `webprobe_usage`, `webprobe_testing`, `webprobe_extraction`; the set is open | Lives in `context/`. |
| 12 — Resource budget | Everything webprobe spawns (browsers, helpers, servers) together stays within 20% RAM / 40% CPU — webprobe's attributed share, not the whole host; plus a host-health guard: admit a browser only while available memory ≥ its reservation + 1 GiB and memory PSI ≤ 5%; CPU PSI reported, not blocking (initially); one host-wide ledger, not per user | The literal whole-host reading would never admit (this host idles at 44–50% RAM, 31–84% CPU). Closes an open question. Detail in `40-lease-queue.md`. |
| 13 — Enforcement | Linux: one parent cgroup holds everything webprobe spawns, kernel-capped at 40% of cores / 20% of RAM (100 ms CPU period); admission also uses a smoothed 5–10 s average. macOS: smoothed admission only | User's round-1 choice "Kernel cap + smoothed". Browsers are the reserved unit. Tail ratified at the 2026-10-21 design gate: "total" = the tighter of host total and any enclosing cgroup limit; a browser above 1.5× its reservation is killed alone (infrastructure exit 4); below that, throttle (`memory.high` 1.25×, `cpu.max`) and pause admission. |
| 15 — ES packages | `pkg/es/core` (`@ludvigalden/webprobe-core`) and `pkg/es/vitest` (`@ludvigalden/webprobe-vitest`): private workspace packages shipping TypeScript source checked by tsc, no npm publishing yet; binary resolution configured path → `WEBPROBE_BINARY_PATH` → PATH probe with `--version`; async one-shot calls, stdin input, strictly validated JSON output, typed exit codes, timeouts | ctxmod precedent. Deferred plan: npm under `@ludvigalden/webprobe-*` with esbuild-style per-platform optional-dependency binary packages (`@ludvigalden/webprobe-linux-arm64` …); plain `@ludvigalden/webprobe` reserved for later use. Names: the user's verbatim ruling and the round-2 choice "All suffixed (-core, -vitest)". See `70-es-layer.md`. |
| 16 — Distribution and session | Binary: distributed like kdlith and ctxmod (the user's original request: "The distribution would be similar as how kdlith and ctxmod is distributed"). Following that precedent: `cargo xtask` → GitHub release tar.gz + `.sha256`, SemVer; the tool installer on this host; the Homebrew tap and stable/beta channels also follow it, with tap/channel specifics confirmed in Story 1 (the earlier finding report calls the channel optional). `webprobe session` holds one lease, reads NDJSON commands on stdin (KDL fragments or typed ops), streams results, releases when the JS process or pipe exits; one-shot KDL runs stay | Closes an open question. The session channel absorbs the escape-hatch residue (444 file reads across 91 MBK files, 14 Skerry DB queries) and is the JS half of a design decision. |
| 17 — Chromium source | webprobe-managed, checksum-pinned install via `webprobe browsers install`: Chrome for Testing where it exists, a pinned Playwright chromium build otherwise; never the shared `ms-playwright` cache; explicit path override kept, but refused if it resolves into the shared `ms-playwright` cache | Vista's shim and peer cache deletions stop mattering; `vista-browser shim uninstall` is not required. Closes an open question. Factual correction (2026-10-30) of the decision's premise: Chrome for Testing does ship a linux-arm64 build (156.0.8078.73 is pinned in `tools/webprobe/browsers.manifest.json` and the managed install uses it on this host); the ruling itself is unchanged. |
| 18 — mTLS | Per-run NSS database for the client certificate; the auto-select-certificate policy is written into webprobe's own managed install's policy directory (the CLI flag was removed in Chrome 151); no machine-wide or root write | Closes an open question for full. Light-class mTLS: unsupported (no client-cert surface in lightpanda at any layer); a light document using `client-cert` is a vet refusal. Root-free realization (per-run policy dir bind-mounted in a user+mount namespace) is unproven until spike S9 (browser-provisioning story); if S9 fails, the fallback ladder (per-install lock / TLS proxy / admin-provisioned setup) returns to the user — nothing pre-authorized. |
| 19 — Wait cap (an open question) | Fixed waits need a reason; default hard cap 1000 ms; a document header may raise the cap to at most 5000 ms, with a reason | FQ's 6000 ms wait becomes a condition wait. Closes an open question. |

## Ratified — design gate (2026-10-21)

Detail lives in the cited design reports (all now `status: ratified`).

| ID | Decision | Notes |
|---|---|---|
| 14 — Reservations and queue | Per-class default reservations (re-measured 2026-11-04 from leased runs: full 640 MiB / 1250 mc, light 64 MiB / 300 mc; the ratified strawman was full 768 MiB / 1 core, light 96 MiB / 0.25 core); raise-only `reserve` header; learned per-document peaks keyed by input digest + class after ≥ 3 samples; admission counts max(reservation, observed); admit below 90% of budget, resume below 80%; FIFO with bounded bypass, cap 3 per head, every bypass observable; lock files + ledger (one fence, one liveness flock per grant), no daemon in v1 | Reservation values carry a re-measurement duty in the driver story. `40-lease-queue.md` |
| Ledger and cgroup layout | Ledger `$WEBPROBE_LEDGER` → `/run/webprobe` → `/tmp/webprobe` (darwin `/tmp/webprobe`); network filesystems refused; `webprobe.slice` with one `<grant-id>.scope` per grant; smoothing window 8 s EWMA; CPU PSI report-only; cross-user: per-user enforcement + host-wide admission, admin-created `/run/webprobe.slice` as optional hardening | `40-lease-queue.md` |
| a design decision — Class granularity | Per-run class for MVP and v1; per-context is the only later extension; per-page rejected | |
| Class rule | No `class` = full; light only by explicit declaration; no `auto`; no substitution ever; `--class full` is the sanctioned override; under light, F or opaque steps are vet refusals; `eval` under light refused until the tripwire spike passes; `init-script` refused under light. **Engine axis re-decided 2026-11-03 (the tecken decision): pinned Firefox and WebKit join lightpanda and Chrome for Testing as managed engines in v1** — see the 2026-11-03 section; the lease/budget/fail-closed semantics are unchanged | `30-browser-classes.md` |
| L3′ | `wait visible\|hidden` is cascade-based (connected + display/visibility cascade, no box) and shared by both classes; `stable` stays full-only | Cascade fidelity is verified by a driver-story spike |
| a design decision — Result store | The per-run directory `$XDG_STATE_HOME/webprobe/runs/<runid>/` (runid = grant ULID) is the record; no cross-run store; `webprobe prune` in v1 — manual, dry-run default, containment-checked, tiered | |
| a design decision — Pixels | `sample`, `contrast`, `dominant` in v1; no `diff`/`baseline=` (no visual diffing in v1) | |
| a design decision — `eval` | JSON-only return, ≤ 64 KiB, ≤ 5 s; full-class by default; every use an elision; `${…}` refused inside script text | |
| a design decision — Providers | One wire format, two transports: the JS session callback and a consumer-owned subprocess NDJSON provider for pure-CLI runs (manifest `--providers` → `$WEBPROBE_PROVIDERS` → `<root>/webprobe-providers.kdl`); unreachable or timeout = infra 4, well-formed op error = 3; no default value on a miss | User ruling at the gate. `70-es-layer.md` |
| a design decision — Driver and locators | Hand-rolled thin CDP (vendored protocol subset, generated types); locators hybrid queryAXTree-first, matching in Rust, exact by default (`~=` substring, `/re/` regex); no injected ARIA engine in v1 | The locator story's exit gate was a cross-class divergence spike on the Skerry sign-in journey; it passed 2026-11-06 with zero resolution differences on the journey locator set, so a design decision stands and role/label are light-verified (AxTree L in the class table) |
| a design decision — Matrix | All cells run by default; `--bail` opt-in; skipped cells are declared elisions; static fan-out before the lease | An axis no step reads is a plan refusal |
| a design decision — kdlith pin | Git-revision pin of `github.com/ludvigalden/kdlith`, literal value fixed at workspace creation with full re-validation | `20-kdlith-integration.md` |
| a design decision — `serve` | `serve dir=` built-in at v1 with lease-injected port and kill-set hooks; the generic JSON-lines host is withdrawn (a stack host is a design decision provider) | |
| Stdin | webprobe reads stdin (bounded), persists `input.kdl` before vet and lease, then has kdlith read a root-anchored copy | `20-kdlith-integration.md` |
| Schema | The consolidated kdlith schema draft (109 nodes, 134 types, profiles `document` and `providers`) is the starting schema | `an uncommitted work record` |
| Exit codes | 0 pass, 1 fail, 2 invalid, 3 error, 4 infra, 5 vacuous, 6 usage, 130/143 interrupted; precedence `6 > 2 > 130/143 > 4 > 3 > 1 > 5 > 0` (error outranks fail); absent-target read = error 3; no dedicated leak code (leak = 1) | `50-fail-closed.md` |
| Vacuity | Every document needs at least one check: zero check sites = vet refusal (2); zero executed = 5; captures never count as checks (capture-only scrapes are refused) | User ruling at the gate |
| Elisions | Exactly four classes (duration wait, `optional` miss, skipped matrix cell, `eval` use), declared per step and counted; never change the code by themselves; `forbid …` header is the strictness lever (no `--warn-as-fail`) | |
| Output | Encodings `text`/`ndjson`/`json` orthogonal to levels `quiet`/`steps`/`trace`/`debug`, each level defined once as an event set; redaction before encoding in every mode | |
| Session / ES | NDJSON session wire as designed; `invalid` session commands count as 3; ES binary resolution never falls back; `pkg/es/vitest` suites are work tests; providers unreserved but inside the run's cgroup; import depth 1, contained under the root; `${` refused in `kdl`-tag values | `70-es-layer.md` |
| Distribution detail | No crates.io publishing. **Re-decided 2026-10-30 (D-HS ruling, user: "Ship it in v1"): a `--variant headless-shell` install ships in v1** — explicit selection only (`run --variant headless-shell` / env), never automatic; documents needing `extension`, `client-cert` or `persistent-profile` are refused under it; second pinned manifest entry per platform plus runpack parity. The earlier "full build only" exclusion is superseded. | D-HS, `an uncommitted work record` |
| Crate layout | `schema/`, generated `pkg/rs/webprobe-kdl/`, `pkg/rs/{plan,driver,lease,report,provider,ext}/`, `tools/webprobe/`, `tools/xtask/`, `pkg/es/{core,vitest}/`, `tests/fixtures/` | `00-architecture.md` |
| Dependencies | kdlith is the only first-party dependency; third-party crates by purpose (clap, serde/serde_json, tungstenite, rustix, libc, ureq, sha2, zip, png, base64, regex); xtask-only crates never ship | |

## Ratified — tecken feature rulings (2026-11-03)

`an uncommitted work record`;
analysis `an uncommitted work record`.

| ID | Decision | Consequence |
|---|---|---|
| T1 — Multi-engine (re-decision) | webprobe installs and drives pinned Firefox and WebKit builds as additional managed engines in v1, with install-line and runpack parity and per-engine capability tables | Supersedes the 2026-10-21 class-rule row's engine axis only; lease/budget/fail-closed semantics untouched. Class-selection naming decided 2026-11-08 (the story): `--engine chromium\|firefox\|webkit` orthogonal to `--class`, default `chromium`, mirroring `--variant` (`WEBPROBE_ENGINE` env); the schema `class` header stays class-only; the light engine is lightpanda alone, so any other engine under class light is the refusal `engine-under-light`; an engine capability the declaration lacks is the vet refusal `engine-lacks-capability`, naming engine and capability in the `full-only-under-light` shape. Pin source decided the same day: playwright CDN pinned builds, checksum-pinned like every manifest entry, licensing (MPL-2.0 Firefox; WebKit LGPL/BSD family; playwright build scripts Apache-2.0) recorded in the manifest provenance; runpack tier `lazy`. Driver surface stays owned by the driver story. |
| T2 — `axe` verb | A first-class `axe` step in v1: structured violations per node with impact, rules, and fix hints in the run tree. axe-core is **not bundled**: webprobe invokes a globally installed axe through `pnpm dlx` (pnpm preferred) with `npx` as fallback — the same posture as T6 | Audits never require agent-written injection JS. A missing Node toolchain or missing axe fails closed (infrastructure 4), never degrades. axe-core stays an external tool, not a bundled asset or crate dependency; kdlith stays the only first-party dependency. |
| T3 — Bundled audit suite | One lease runs the check battery (a11y, headers, console-clean, overflow matrix, screenshots) and emits one structured verdict | Removes the per-consumer validator scaffold; the work is verdict aggregation and the recipe library, not new verbs. |
| T4 — Run diffing | Compare two runs' step results (`webprobe diff run-a run-b`) | Needs a stable run-artifact format (the story output). |
| T5 — Agent output mode | Compact per-step verdicts plus failure evidence (code, counts, failing labels with locator and expected/actual, durations, artifact paths) for agent consumption | Scope check: verify what the story already emits before designing. |
| T6 — Lighthouse posture | Lighthouse is wrapped as a step but webprobe never bundles Node dependencies: it invokes Lighthouse through `pnpm dlx` (the ruling's "pnx") with `npx` as fallback, requiring a globally installed pnpm/npm | A missing Node toolchain or missing Lighthouse fails closed (infrastructure 4), never degrades. Lighthouse stays a pinned external tool, not a crate dependency. |
| T7 — Six pure-KDL recipes | a11y-state-sweep, typography-from-token, viewport-reflow (+ player-geometry), keyboard-focus-journey, header-policy, network-leak ship as importable recipe fragments | Profiles-story scope; expressible today with no code change; consumers import them and bind `param`s. |

## Ratified — end-of-epic rulings (2026-11-09)

Six packets from the closed testing campaign, each ruled with its
recommended option (decision packets:
`an uncommitted work record`).

| ID | Decision | Consequence |
|---|---|---|
| E1 — List comparison | `in` and list-typed operand comparisons carry a small closed set of modes: `count-eq` (list length equals a nonnegative-integer expected) and `contains-any` (any list item equals any expected item, scalar or list candidate). Everything outside the set — `in` itself, scalar ops on list operands — refuses by name: `list-compare-mode`, `list-operand-required`, `count-expected-invalid`, at vet (exit 2) where list-typedness is static, at run time (exit 3) otherwise | Closes campaign a campaign finding/a campaign finding (the blanket refusal) without opening a general query language. |
| E2 — Light downloads | Superseded 2026-11-15 (at lightpanda 1.0.4): downloads run on light with a declared limitation — byte-exact files land, but no CDP download events exist, so completion is observed by polling the sink (appearance + stable size), and a server Content-Disposition filename wins over the link's `download` attribute (full honours the attribute; with no header it names the file on both classes). The named refusal `downloads-unsupported-under-light` is retired; its guard stays armed for a future revision that drops downloads. The v1 form (full-only, `Downloads, No`) closed a campaign finding | The LIGHT and CONSERVATIVE_LIGHT declarations carry `(Downloads, Yes)` recorded against 1.0.4; the driver watches light downloads by polling. Closes a workaround Part-B downloads row. |
| E3 — `in-frame` under light | Honest No: lightpanda exposes no `contentDocument`, so frame-scoped locators refuse under light by name (`in-frame-unsupported-under-light`) | Corrects the class table's overstated light capability. Closes a campaign finding. |
| E4 — `goto` error-status posture | One cross-class contract: `goto` on an HTTP error status fails `navigation-failed` (exit 3) in both classes; light observes the status through the page's own same-origin re-fetch of its settled URL, and an unobservable status fails rather than passes | Closes a campaign finding. Success-status goto passes in both classes. |
| E5 — Template-delivered locator | A locator that does not parse after template interpolation is a named run-time refusal at exit 3 (`locator-unparseable`), never exit-4 infra; statically literal unparseable locators stay vet refusals | Closes a campaign finding. |
| E6 — WebKit iana.org https | The pinned WPE WebKit build never commits https to iana.org (suspected WPE TLS behavior); recorded in the manifest provenance and the WEBKIT declaration notes; nothing product-side to fix | Disposition of a campaign finding, routed to the pinned-build provenance owner. |

## Ratified — the story leftovers wave (2026-11-10)

| ID | Decision | Consequence |
|---|---|---|
| a workaround — HAR capture | Opt-in capture of a run's browser network traffic as one HAR 1.2 file in the run tree's `net/har.har`. The opt-in is the document header `har #true` (never a flag, never on by default): the document is the persisted, reproducible unit, and vet must refuse before any lease. Refused at vet by the class-needs table under any backend whose declaration lacks `network-events` (the engines by `engine-lacks-capability`; a future light declaration by `full-only-under-light` — light declares it Yes, recorded against 1.0.4). The capture spans every page and context, records no bodies (requests, responses, headers, timings as the backend reports them), is redacted through the secret funnel like every text artifact, and is a declared artifact: `run.json` records its path and digest, and a capture that cannot be taken, redacted or written fails the run by name (`persistence-failed`), never a silent empty file. | Closes the story "no HAR in v1" deferral; retires the open row below. `http` steps are webprobe-side requests and never appear in a browser HAR. |
| a workaround — Timeout and exhaustion cause codes | Codes exist for the timeout family and for loop/bound exhaustion, closing the story vocabulary deferral. Loop-bound exhaustion — a `repeat … until` or `retry-until` whose `until` never holds inside its bound — carries `bound-exhausted` (exit 3, an execution error, never a FAIL: the exit-1 meaning's "loop-assertion exhaustion" wording predates the 2026-11-01 waits story, which made exhaustion the step's own error, and is corrected). The session's init-declared wall-clock deadline carries `session-timeout` (exit 3) instead of the recorded bare `timeout`: the tree's timeout codes all name their subject (`step-timeout`, `lease-timeout`, `provider-timeout`, `external-tool-timeout`), so a subject-less spelling would be the odd one out. | The exit class of no case moves — pure naming sharpening, fail-closed intact. Fixtures: `drive=exec-until-timeout`, `drive=exec-retry-timeout`, `drive=session-deadline`. |
| a workaround — Naming-consistency sweep | The the story naming rulings swept across the whole tree as behavior-preserving renames, never new vocabulary. Two renames applied: the queue-position progress field is `ahead_of` (it had shipped as vista-inherited `aheadOf`, the only camelCase JSON key beside the ratified `schemaVersion` exception); and the session wire's over-cap reason prefix reads `input-too-large: …` (it had shipped snake-cased while the `code` field beside it and the vet-path message already carried the kebab spelling). Confirmed deliberate, not renamed: the three list-comparison spellings shared by the plan refusal table and the runtime code table (decision E1 names both tiers). Renamed by the 2026-11-10 ruling (coordinated, while the ES packages are unpublished): the session wire event type is `protocol-error`, kebab like the `code` field beside it; the ES session client moved with it, so no consumer sees the old snake spelling. | Both renames pre-date any published schema, so the additive-only rule is not engaged; every in-tree consumer moved with them. Routed, not renamed: none — the sweep found no ruling-demanded rename blocked by a committed consumer. |
| a workaround — Whole-run deadline | The `timeout run-ms` document header (read by the generated reader since the schema story, consumed by nothing) is the whole-run deadline of a one-shot `webprobe run`, ruled 2026-11-10 (option: wire as whole-run deadline). Semantics per the ruling, consistent with `--lease-timeout`: the bound is the outermost cap of the attempt and its expiry is infra-class exit 4 with the named code `run-timeout`, judged at poll/boundary sites by a flag-and-cancel watcher (the session deadline watcher's pattern), never a new timer shape. A smaller per-step timeout fires first; run-ms catches what steps let slip. A walk that finishes but overran its budget is no pass — the post-walk check flips it. The session is untouched: its wire-declared `timeout_ms` keeps `session-timeout`, and a session command's header `run-ms` stays unconsumed (one-shot-only, the ruling's scope). **Re-decided 2026-11-11 (practice-round ruling, item 2): the deadline is armed when the lease is granted, not at submission — resolution and the queue wait are excluded, and the bound covers first execution to exit. A queued run is not penalized for host congestion; a queued ticket is no longer dropped by run-ms (its bounded wait ends `lease-timeout` instead), superseding the 2026-11-10 anchor ("armed once the accepted document is known, covering resolution, the queue wait and the walk") and its "a queued ticket whose run-ms runs out leaves the queue" sentence.** | Fixtures: `drive=exec-run-deadline` (exit 4, `run-timeout`), `drive=exec-run-headroom` (a generous budget passes), `vet=queued-run-ms-waits` (a blocker-queued run with `run-ms=300` and `--lease-timeout 1s` ends `lease-timeout`, never `run-timeout`). Draft spec `context/` exit_codes row 4 and document_anatomy's timeout row name it. |

## Ratified — a workaround–a workaround rulings (2026-11-13)

Rounds 4, 8, 9 and 10 of the cover-all-remaining-debts intent
(`an uncommitted work record`).

| ID | Decision | Consequence |
|---|---|---|
| a ruling — Delivered files read at vet | **Deliberate re-decision extending a story issue §5 rule** (which named only `const-from`/`read-file`/`glob`): `upload` files, `route body-file`, `http body-file` and `init-script file=` are vet-time host reads before the lease, on `vet`, `run` and every session segment. Same interpolation rules and refusal codes: a missing file — or an `init-script` naming neither text nor file — is `host-file-missing` (exit 2), a non-UTF-8 init-script file `host-read-unmatched`, a post-lease path `host-path-unresolved`. Each read appends a `host_files` digest to run.json. The interpreter delivers the vet-read bytes; `upload` hands CDP a path, so it re-reads and re-digests the file and a mismatch is infra (exit 4) | `host-file-missing` is retired from the runtime (exit 3) report table: nothing raises it at run time any more. Fixtures: `vet=refusals/host-{upload,route-body,http-body,init-script}-missing`, `vet=accept/host-deliveries-pre-lease`, `drive=exec-upload-digest`, `drive=exec-route-body-digest`, `drive=session-host-delivery-missing`. |
| a ruling — Param without default at plain `vet` | Keep the `host-path-unresolved` refusal for a host path built from a param with no default when plain `vet` runs without `--set` | Confirms the ec5e329 fail-closed reading; a ruling inherits it unchanged. |
| a ruling — Per-key `press` | A multi-key `press` reports one record per key (`…/key[i]`, `pressed <key> (i/n)`); keys after a failure record `not-run` | Landed `290d6df` (user chose this over document-only) |
| a ruling — Secret floor | A secret holds at least 4 bytes: a short `--set` secret is usage (exit 6) before the lease; a short secret bound at run time fails its step `secret-too-short` (exit 3) | Landed `1732cbe` |
| a ruling — Loop ceiling | Nested loops are refused at vet above a fixed 10,000 worst-case iterations (`loop-ceiling-exceeded`); no header raises it; `run.json` records `loop_iterations` | Landed `3a1611f` |
| a ruling — Session short secret | A session `run` carrying a short secret answers `invalid`; its scope rolls back; the session's final exit counts it | Landed `1732cbe` |
| a ruling — Env secret marker | The floor applies only to `env` reads marked `secret=#true` (the marker the schema gained); unmarked reads are redacted but not floored | Landed `1732cbe` |
| a ruling — Optional absorbs a short secret | An `optional` step whose secret is shorter than 4 bytes records a declared elision and the walk continues | Landed `63f673b`; overrules the `1732cbe` reading |
| a ruling — `optional` on more verbs | `http`, `response`, `download`, `storage`, `cookies`, `let` and `set` take `optional`, absorbing a short secret or the verb's own miss (`http-failed` outside 2xx, `response-unmatched`, download incomplete, `cookie-unmatched`); `let`/`set`/`storage`/unnamed `cookies` accept it only beside `secret=#true` (`optional-not-applicable`) | Landed `233670e` (user chose this over leave-as-is) |
| C11 — `vet --providers` | `vet --providers <file>` (and `$WEBPROBE_PROVIDERS`) validates a named manifest even when the document calls no provider | Landed `a7644f4` (the ratified a design decision flag) |
| C10 — Vet-time host reads | `const-from`/`read-file`/`glob` read at vet before the lease (missing file exit 2), extended to delivered files by a ruling | Landed `ec5e329`, `161b9ef` |

## Ratified — popups (2026-11-13)

Rulings 5, 6, 15 and 16 of the cover-all-remaining-debts intent
(`an uncommitted work record`).
Closes the former Open row "Popups / `window.open`".

| ID | Decision | Consequence |
|---|---|---|
| B03 — Popups in v1 | A wrapping `popup "name" { … }` block binds the page its trigger opens: children run on the opener, and a nested `page "name" { … }` re-enters the popup in the opener's context. A popup that never arrives fails `step-timeout` (exit 3); the popup closes at block end whatever the outcome; a popup no block wraps is closed and recorded as a `guard/popup` warning. Light refuses by name (`popups-unsupported-under-light`) and declares `popups-unobservable-on-light`; firefox/webkit refuse through their undeclared `popups` capability | Landed `61f8631` (binding, nested page, stray-popup warning, class refusals) |
| B03 — Popup first load | The popup is attached paused and its context setup (init scripts, routes, extra headers, viewport, service-worker block, TLS stance) and guards are sent in one batch before it is released, so they hold from its first document. `popup-setup-late` and `popup-first-load-unguarded` are retired | Landed `7ab3a35`; report `an uncommitted work record` |

## Ratified — lightpanda 1.0.4 capability rulings (2026-11-15)

Rulings 25–27 of the cover-all-remaining-debts intent, round 13
(`an uncommitted work record`),
on a workaround Part-B probe packet
(`an uncommitted work record`)
at the managed lightpanda 1.0.4 (Part A, `abd77b6`/`d96fea4`).

| ID | Decision | Consequence |
|---|---|---|
| 25 — Light downloads | Enabled with a declared limitation: byte-exact files land via `Browser.setDownloadBehavior`, but lightpanda emits no CDP download events, so completion is observed by polling the file's appearance and size stability; a server Content-Disposition filename wins over the link's `download` attribute (full honours the attribute; with no header the attribute names the file on both classes). The named refusal `downloads-unsupported-under-light` is retired; its plan guard stays armed | LIGHT and CONSERVATIVE_LIGHT carry `(Downloads, Yes)` recorded against 1.0.4; the driver polls the light sink (drive row exec-download-light); the limitation is declared in `browser_classes.md` |
| 26 — Light multi-page | Enabled: 1.0.4 grants additional page targets in one browser context with per-target event routing (exact full-class fidelity, 5/5). The `light-cardinality` vet refusal is retired; its guard stays armed for a future revision | LIGHT and CONSERVATIVE_LIGHT carry `(MultiPageContext, Yes)`; `lower.rs`'s cardinality walk no longer runs while the declaration says Yes |
| 27 — Light fetch routing | Enabled: `route` blocks (abort, mock/fulfil, header rules) run under light with exact full-class fidelity in the driver's own router shape (5/5 per mode), superseding the 2026-11-04 "intercepts nothing" record | LIGHT and CONSERVATIVE_LIGHT carry `(FetchRouting, Yes)`; `route` under light is no longer a vet refusal |

Probe facts that needed no ruling and stay as recorded contract:
script disabling still refused at 1.0.4 (an earlier ruling's fallback stands,
`4ab3d91`); computed style and geometry return faux values (a design finding);
popups, iframes, multi-browser-context unchanged.

## Design constraint (derived, not user-ratified)

| ID | Constraint | Basis |
|---|---|---|
| Fail-closed | No degraded path exits 0; no silent full-to-light downgrade; zero executed checks is vacuous and non-zero; every elision is declared | Derived from the user's "robust tool" phrasing, the fail-open corpus precedents, and the validators-fail-closed and gates-exhaustive doctrine (intent decision 6, relabelled after intent validation a validation finding). Treat as binding for design; see `50-fail-closed.md`. |

## Open (owned by later implementation stories)

| Item | Settled by |
|---|---|
| Light-class spikes (tripwire, LP click/fill, CSP, cascade fidelity, hover upstream ask, sequential light pages) | driver story, on a working lightpanda. The capability-probe spike is retired (E2, 2026-11-09): downloads are full-only v1 |
| Locator cross-class divergence | locator story (its exit gate) |
| Root-free mTLS realization | browser-provisioning story spike; failure returns to the user |
| Reservation calibration | driver story re-measurement |
| Async runtime (sync `tungstenite` + threads recommended) | driver story; reaches the user only if tokio is objectionable |
| Literal kdlith pin; generated-crate git-packaging workaround | workspace-foundation story |
| Request headers, host mapping, `serve` configurable CSP | driver story |
| Darwin cross builds, tap/channel specifics, consumer package-manager posture, the lint gate `tsc` arming | session/ES/distribution story |

## Open questions (intent §7)

All closed. an open question's light residue closed at the design gate: lightpanda
does not support client certificates.
