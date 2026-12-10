# Decisions

The decisions the CLI holds to, as built. Each is binding: changing
one is a deliberate re-decision recorded with the change that makes
it, never drift. The consumer module states the observable rules (the
exit table, the class rule, the queue); this page records why they are
what they are, and what webprobe deliberately does not do. Leftovers and
deferrals, with what would reopen each, are in `52_leftovers.md`.

## Scope

| Decision | Consequence |
|---|---|
| webprobe is a standalone CLI whose only first-party dependency is kdlith | It reimplements what it borrowed from earlier in-house browser tooling (the lease/queue semantics, an interaction step grammar) and keeps no compatibility with their formats; none is a crate, subprocess or runtime dependency. |
| One document format covers work tests, extraction and control flow | Scrapes and tests share the vocabulary, the class rule and the exit table. |
| No product behavior in webprobe | No built-in providers, prologues or product data. Consumers plug in through providers and imported fragments. |
| webprobe is the host's sole browser arbiter | Its queue admits every browser of either class on the host; there is no coexistence with another lease ledger. |
| Raw CDP behind one driver abstraction, not a Playwright wrapper | A hand-rolled thin client over a vendored protocol subset with generated types, on one reader thread per connection (`tungstenite`, no async runtime). |

## The document

| Decision | Consequence |
|---|---|
| The schema is a kdlith schema definition, and the reader is the crate kdlith generates from it | `20_kdlith_integration.md`. |
| Imports are depth 1 and confined to the document root | A fragment may not import; `.`/`..` segments and absolute paths are refused, and containment is checked plan-side. |
| Fixed-time waits are capped and reasoned | `wait-at-least <ms> reason="…"`; 1000 ms by default, raisable by a `wait-cap` header to at most 5000 ms with a reason; every use is an elision. Condition waits (network idle with a quiet window, animations settled, bounded `retry-until`) are the alternative. |
| `eval` is bounded and visible | JSON-only return of at most 64 KiB, at most 5 s, `${…}` refused inside script text, every use an elision. |
| Host reads happen at vet | `const-from`, `read-file`, `glob` and the files `upload`, `route body-file`, `http body-file` and `init-script file=` deliver are read before the lease and digested into `run.json`; a missing file is a refusal (exit 2), never a run-time error. `upload` re-reads and re-digests at run time, and a mismatch is infrastructure (exit 4). |
| Loops have a fixed ceiling | Nested loops whose worst case exceeds 10,000 iterations are refused at vet; no header raises it. |
| Secrets have a floor | A secret holds at least 4 bytes. Short on the command line is usage (6); short when bound at run time fails the step (3), unless the step is `optional`. |
| List comparisons use a closed mode set | `count-eq` and `contains-any`; anything else on a list operand is refused by name rather than opening a general query language. |
| HAR is a document opt-in | `har #true` in the header, never a flag; vet refuses it where the backend declares no network events; a capture that cannot be taken, redacted or written fails the run by name. |
| The run's deadline starts at the grant | `timeout run-ms` covers first execution to exit; the queue wait is bounded by `--lease-timeout` instead, so host congestion never consumes a run's budget. |

## Classes and engines

| Decision | Consequence |
|---|---|
| No `class` means full; light only by declaration; no `auto` | Deriving the class from the steps fails for opaque script, which the plan cannot see into (`30_browser_classes.md`). `--class full` is the sanctioned override; there is no substitution in either direction. |
| Class is per run | Per context is the only extension considered; per page is rejected. |
| Capabilities are declared data, recorded from verified facts | An accepted CDP reply is never evidence of behavior. An engine's undeclared capability is a vet refusal naming engine and capability. |
| Firefox and WebKit are managed engines beside chromium | Selected with `--engine` on the command line, never in the document; each is a full-class renderer and leases with the full reservation. |
| Browsers come from webprobe's own checksum-pinned builds | Chrome for Testing where a build exists, playwright CDN builds for firefox and webkit, the lightpanda release for light. Never a shared browser cache: an override that resolves into one is refused. |
| relmap serves the pinned builds when it is found | Override, then served, then managed. The carried library is generated from the manifest, so relmap serves only webprobe's pins; relmap's refusal stops the run (`browser-served-refused`) and never falls to the managed install; no variable switches the served source off (`30_browser_classes.md`). |
| Hostname mapping is a command-line choice, exact and loopback-only | `--map-host HOST=ADDRESS[:PORT]` adds chromium resolver rules after the fixed `*.localhost` one, never in the document, since the port is the host's. A rule names one lowercase hostname, never a pattern, and an IPv4 loopback target; a second rule for a hostname is refused, never last-wins. The `http` step resolves through the same rules, so a mapped name never reaches the system resolver; a light run, a non-chromium engine and a `lighthouse` step, whose browsers the rules cannot reach, are usage before the lease. Nothing on the host is written. |
| TLS in front of a mapped hostname is run-scoped and pinned, never trusted | `--tls-host HOST` names a `--map-host` hostname whose rule gives the plain-HTTP upstream and its port; the run terminates TLS on a loopback listener of its own and relays the bytes unchanged. A per-run CA, name-constrained to exactly the `--tls-host` names, signs one leaf naming exactly them; no private key is ever written, and the CA's is dropped once the leaf is signed. chromium trusts the leaf by its SPKI hash alone (`--ignore-certificate-errors-spki-list`, which also clears a name mismatch, so the listener answers only its own SNI); there is no blanket certificate switch and nothing enters a trust store. The `http` step reaches the same listener and trusts the run CA for those names alone. A mapped hostname's `http` connection never takes an environment proxy, which would resolve the name outside the rules. |
| The headless shell is an explicit variant | `--variant headless-shell` only, never automatic; documents needing extensions, client certificates or persistent profiles are refused under it. |
| Client certificates use a per-run NSS database and managed policy | The policy is realized inside a private mount namespace over the managed install, so nothing machine-wide is written; there is no light-class client-certificate support. |

## Leases and the budget

| Decision | Consequence |
|---|---|
| Lease everything | No browser of either class starts without a live grant. |
| A resource budget, not a browser count | Everything webprobe spawns stays within 20% of RAM and 40% of CPU, behind a host-health guard (`40_lease_queue.md`). |
| Kernel cap plus smoothed admission | On Linux one parent cgroup holds everything webprobe spawns, and admission reads a smoothed average. macOS has no cgroups and no memory-pressure source, so until a darwin source for the host guard exists the lease side refuses there rather than admit without one. |
| Lock files and a ledger, no daemon | One fence serializes ledger changes; one liveness lock per grant proves its holder alive; the webprobe process is its own keeper. |
| One session is one lease, one browser, serial commands | Decided 2026-12-08 for long-lived hosts (W6). A host that wants N fetches at once runs N `webprobe session` processes, which the queue admits against the budget like any other leases; there is no pooling flag, no multiplexed session and no daemon. Reuse across unrelated fetches is `reset` (every context closed, the jar, storage, routes and variables gone, browser and lease kept), and a reset that keeps the jar is refused, so cookies cross a fetch boundary only by an explicit `set-cookie` or `load_cookies_json`. A command's `deadline_ms` counts from when it starts, ends a provider callback wait as it ends a driver wait, and fails closed: a step that finishes past it still makes the command `command-timeout`, never `pass`. Range errors in the session's time bounds are protocol violations, never a silent default. |

## Results

| Decision | Consequence |
|---|---|
| The exit table and its precedence are data in the report crate | Error outranks fail: a run with one FAIL and one error exits 3, because part of the document went unchecked. |
| Every document needs a check, or a declared extract purpose with a required capture | Re-decided 2026-12-07 for extraction. Without `purpose extract`, zero check sites is a vet refusal and captures never count, so an undeclared capture-only scrape is still refused. With it (and a `reason=`, else `extract-without-reason`), the document must hold a required capture site (a content read with `as=`: text, html, value, natural, attr, list, count, title, url; a `download`; a `screenshot as=`; an `http save-body=#true`; none `optional`; the environmental reads console, stability, cookies and storage never count) or is refused; a run in which no required capture executed is exit 5, whatever checks ran. `captures_executed` counts executions, and a saved `http` body counts only on a 2xx answer. An empty `list` stays a value unless `min=` says otherwise. The purpose is document-only, never a flag. |
| Exactly four elision classes | Duration waits, `optional` misses, skipped matrix cells, `eval`/`init-script` uses; declared per step, counted, never changing the code alone. `forbid` in the header is the strictness lever; there is no `--warn-as-fail`. |
| An `optional` miss scopes to its own step | The walk continues against the page as it actually is; only a step error stops the rest of its page. |
| Every timeout names its subject | `step-timeout`, `session-timeout`, `command-timeout`, `lease-timeout`, `provider-timeout`, `external-tool-timeout`, `run-timeout`; loop exhaustion is `bound-exhausted` (3), never a FAIL, since an exhausted loop judged nothing. |
| The run directory is the record | No cross-run store; `webprobe prune` is manual, dry-run by default, containment-checked and tiered. |
| No visual diffing | Pixel `sample`, `contrast` and `dominant` only; no `diff` or baseline images. |

## Integrations

| Decision | Consequence |
|---|---|
| webprobe has no robots layer, deliberately | Decided 2026-12-07 (W8). Whether to honour or ignore a site's robots policy, and which identity and proxy a run presents, are the declarer's choice: webprobe passes the declared identity and proxy through (`identity`, `proxy`) and judges none of them. It never fetches, parses or enforces `robots.txt`, has no flag, header or default for it, and adds no silent politeness filter; a host such as loam decides before it writes the document. Any future robots handling would be a deliberate re-decision recorded here, never a quiet layer. |
| Identity and proxy are opt-ins of chromium and light (since 2026-12-09); a proxy credential is a secret param and never leaves the debug connection | Decided 2026-12-08 (W8), light added 2026-12-09. `identity` is a context option sent with `Emulation.setUserAgentOverride` on every page and worker target; `proxy` is a process option beside `ignore-https-errors`. Both are declared for the chromium build and, since 2026-12-09, for light (a capability is declared only from a recorded probe; firefox and webkit have none and refuse with `engine-lacks-capability`). On light the identity covers pages only (no worker target is announced), a Mozilla user agent is refused (`identity-impersonation-under-light`), an `https` proxy is refused (`proxy-invalid`), and bypassed hosts go through `NO_PROXY`. Proxy schemes are `http` and `https` with an explicit port; SOCKS is refused, since the browser cannot answer a SOCKS credential. The credential is `credentials="${NAME}"` of a secret `param` holding `user:password`; userinfo in the url or a literal is `proxy-credentials-literal`. It is never on the argv (chromium ignores userinfo and an argv is host-readable): the driver answers the proxy's own `Fetch.authRequired`, once per request, only for a `Proxy` challenge. Mapped hostnames ride the bypass list, so they never use a proxy. A session segment cannot set a proxy (its browser is already launched), and a `lighthouse` step beside one is refused, since its own browser would leave unproxied. |
| Challenges are solved by default when a CapSolver key is in the environment; blocks are respected only by an explicit switch; robots rules stay unenforced | Decided 2026-12-10, by the operator's ruling, which inverts the Rig family's earlier posture (there a solver budget defaults to zero, so nothing is ever sent without an explicit budget). The defaults are deliberate, and an agent does not invert them without the operator's word: changing one is a re-decision recorded here, with the change that makes it. `CAPSOLVER_API_KEY` set means a `class full` chromium navigation that lands on the Cloudflare challenge page, or on a shown Turnstile or reCAPTCHA v2 widget, has it solved through CapSolver with no per-call budget; unset, nothing is ever sent and a challenge page fails the navigation naming the variable. The Cloudflare challenge page is solved only through a declared `proxy`, since CapSolver's task takes one and binds its clearance to the proxy's address; hCaptcha, the light class and the engines are not solved. A site that keeps asking is stopped, never answered again: at most `--max-solves` solves in a process (`policy.rs`, default 5), two attempts for one host however they are reached, and a challenge that returns after a solve that reported success is a repeat, of which one is tolerated; a solve the vendor fails is never retried. Each attempt is one line in the log, and each stop one line that names the host, the challenge and the counts and, for a challenge page, fails the step, which no `optional` absorbs. `--respect-blocks` (`run` and `session`, hidden from the help listing, off by default) restores the earlier behaviour: no challenge is found or solved whatever the environment holds, and the browser is not kept from reporting itself as automated. Outside that switch the chromium launch adds `--disable-blink-features=AutomationControlled` and an init script answering `undefined` to `navigator.webdriver`, ported from fetchx's browser transport, which keeps both always on; fetchx's canvas noise, which fetchx keeps off by default, is not ported. The robots decision two rows above is unchanged: `robots.txt` is never fetched, parsed, enforced or forged, with or without a key, and with or without the switch. |
| Providers: one wire, two transports | The session's JS callback and a consumer-owned NDJSON subprocess; unreachable or timed out is infrastructure (4), a well-formed op error is 3, and there is no default value on a miss. |
| Audits and Lighthouse are external tools, never bundled | `axe` and `lighthouse` resolve pinned packages through the global pnpm (`npx` as fallback) at run time; a missing toolchain fails closed (4). |
| The TypeScript packages are private workspace packages | TypeScript source checked by `tsc`, no build step, consumed from git tags; npm names under `@ludvigalden/webprobe-*` are reserved, with per-platform binary packages as the recorded plan. Binary resolution never falls back past a configured path that fails. |
| No crates.io publishing, and no packaging task | Releases are declared in `map/lines.kdl` and recorded in `changelog/`; archives are cut by hand from a tagged commit. |
