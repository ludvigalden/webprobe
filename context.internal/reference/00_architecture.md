# Architecture

webprobe is one binary over seven library crates and a generated reader.
A document arrives on stdin and passes through a fixed sequence of
stages; `vet` stops after the plan, so it never requests a browser.

## The pipeline

```
stdin (one KDL document)
  -> input     bounded read; persisted as <run>/input.kdl with its digest
               before vet and before any lease
  -> read      the kdlith reader generated from schema/ reads a
               root-anchored copy, so imports resolve against the
               caller's tree
  -> plan      locator parse, class derivation, variables, imports,
               host reads, refusals; vet ends here (read and plan run
               inside the vet library, with the binary's hooks)
  -> lease     budget ledger, queue, grant, cgroup scope, liveness,
               release on every exit path
  -> driver    CDP to the leased backend (chromium, firefox, webkit or
               lightpanda) behind one abstraction with declared
               capabilities
  -> report    per-step records, the run tree, the encodings and levels,
               redaction and the leak scan
  -> exit      the exit table and its precedence
```

`webprobe session` holds one lease for its whole life and drives the
driver and report stages from NDJSON commands on stdin; one-shot `run`
stays beside it. The TypeScript packages sit on top of both. A host
that wants concurrency runs several sessions as several processes; one
session never multiplexes (`10_decisions.md`). The session's wire
(`session/protocol.rs` parses, `session/mod.rs` owns the loop and its
ends, `session/commands.rs` the per-command results and `reset`,
`session/events.rs` the framing and the wire's redaction) is named
`webprobe-session/1` in `hello`.

## Crates

| Path | Role | Depends on |
|---|---|---|
| `pkg/rs/webprobe-kdl/` | the typed reader `kdlith gen schema` writes from `schema/` | kdlith |
| `pkg/rs/plan/` | typed items to a validated plan: locators, class derivation, variables, imports, host-path containment, the refusal table, the one policy-number table (`policy.rs`), the per-class and per-engine capability declarations (`declare.rs`), the `HostFs` trait every filesystem check goes through, and the policy pass (`Deny`) | webprobe-kdl, kdlith |
| `pkg/rs/vet/` | `webprobe-vet`, the one vet implementation: `vet(VetRequest) -> VetReport` over host hooks (a `Reader`, a `HostFs`, a `BudgetSource`, a `ProviderCheck`) and a `VetPolicy`; the host reads and their digests, cookie-jar decoding, `cores` parsing, the built-in schema text and its digest; `StdFs` natively, `NoFs` for a host that reads nothing. `std` only, `#![forbid(unsafe_code)]`, no libc, threads or network | plan, webprobe-kdl, report |
| `pkg/rs/lease/` | the host-wide ledger: locks, records, admission, queue, cgroup enforcement, learned peaks, the one launch under a grant and the one tool start before a grant | — |
| `pkg/rs/solver/` | the solving step: the service client (`service.rs`), the solve ledger with the per-process ceiling, the per-target limit and repeat detection (`ledger.rs`), and the challenge pass's decisions behind the `Site` trait (`pass.rs`), and the one predicate for how a browser presents automation (`lib.rs`); the page side is the driver's (`driver/src/challenge.rs`) | plan (the limit table) |
| `pkg/rs/driver/` | the CDP driver: transport, the generated protocol module, page, interaction, waits, geometry, audit, HAR, popups, the page side of the challenge pass; a binary's identity and the declaration it may speak for (`declare.rs`, re-exporting plan's declarations) | webprobe-kdl, plan, lease, solver |
| `pkg/rs/report/` | run outcomes as data: the exit table, precedence, the code vocabulary, step records, the run tree, the encodings, secret redaction | — |
| `pkg/rs/provider/` | the provider wire, the manifest, the subprocess and callback transports | lease |
| `pkg/rs/ext/` | pixel analysis and the static `serve` child | lease |
| `tools/webprobe/` | the binary: argument parsing, stdin input, execution, `browsers`, `prune`, `runs`, `doctor`, `status`, `capabilities`, `warm`, `probe`, `diff`, `session`; the browser manifest | every crate above |
| `tools/xtask/` | `lockcheck`, the dependency-boundary check | — |
| `pkg/es/core/`, `pkg/es/vitest/` | `@ludvigalden/webprobe-core` (binary resolution, one-shot runs, the session client) and `@ludvigalden/webprobe-vitest` (checks and verdicts as vitest results) | the binary, by subprocess |
| `tests/tools/` | the fixture harnesses, the report replay tool, and the spikes; the vet suite's `library` category runs in process through `webprobe-vet` | the binary, by subprocess |

The report crate owns the exit code: step records and the run summary
never feed it. The lease crate is the only place a browser process is
spawned. `lockcheck` keeps the shipped binary's dependency closure free
of anything under `tests/`, and the closures of `webprobe-vet` and
`webprobe-plan` free of `driver`, `lease`, `provider`, `ext`, `libc`
and `ureq`.

## The vet library

`webprobe vet`, `webprobe run` and a session's per-command vet are one
implementation: the binary stages the document (input persistence, the
run tree) and answers the library's hooks, and the
library decides. The binary's hooks: the stdin document read in memory
under the built-in schema, anchored in the root (`Reader`), `StdFs`, the lease's
budget probe (`BudgetSource`, asked only when a document reserves
something), and the provider manifest (`ProviderCheck`); its policy
is `VetPolicy::ALLOW_ALL`. An embedding host supplies its own, and the
library fails closed where it supplies none: `VetRequest::new` starts
from `VetPolicy::deny_all()`, no `ProviderCheck` refuses every
`provider` step as `provider-undeclared` and every `secret` step naming
a command source as `secret-source-undeclared`, and no budget judges none
(the one unbounded default: `deny_all` sets no reserve cap). A
filesystem that does not resolve links (`HostFs::resolves_links`, false
for `NoFs`) cannot judge where a path leads, so every `import`, `serve`
and host path is refused as `policy-denied`; a filesystem that answers
true must canonicalise through links. A `VetPolicy` refuses what it
does not allow as `policy-denied` naming the item, before lowering, so
a denied path is never probed (the `Reader` may already have read an
import's documents). Its `max_reserve` requires a document to declare
both `reserve` fields within the cap, since the lease takes declared
fields as written and may raise an undeclared one to a learned
estimate up to the budget. A
`SiteOrigin` places every site of an embedded subtree in the file it
is written in. `accepted` is the report's only acceptance signal, and
its `Debug` never prints a host value. The map's `webprobe.vet-wasi`
check builds `webprobe-vet` for `wasm32-wasip1`, so `relmap check`
fails when the library stops building for WASI.
The session's segment vet uses the library's pieces (`HostFs`, the
host-read pass) with its own lowering of a segment.

## Document shape

A root `probe <name>` carries header items (`class`, `param`, `root`,
`base`, `wait-cap`, `forbid`, `guard`, `timeout`, `reserve`, `serve`,
`har`, `import`) and `context` blocks holding `page` blocks of steps;
a bare `page` gets an implicit context. Client certificates,
extensions and persistent profiles are context options. The context
owns the cookie jar: several pages share it, and `http` steps use it.
The full vocabulary is the consumer module's `document_anatomy.md`.

## Output model

Encoding (`text`, `ndjson`, `json`) is independent of level (`quiet`,
`steps`, `trace`, `debug`), and each level is defined once as an event
set. Secrets are redacted before encoding in every mode, and a secret
found in any artifact is a FAIL. The per-run directory under
`$XDG_STATE_HOME/webprobe/runs/<runid>/` (the run id is the grant's
ULID) is the record; there is no cross-run store, and `webprobe prune`
removes old runs by hand.
