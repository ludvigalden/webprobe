---
description: >-
  The webprobe repository for its maintainers: the layout, the workspace
  conventions, the rules every change keeps, how a change is verified,
  where new context belongs, and which reference file to read for each
  part of the workspace.
binds_to_depth: main...
---

# Working on webprobe

webprobe reads one KDL document on stdin, validates it through a reader
crate kdlith generates from webprobe's own document schema, leases a
browser from a host-wide queue it arbitrates itself, drives the browser
over CDP, and reports a result per step with an exit code that says
whether every check passed. The reference files under
`context.internal/reference/` describe the workspace as built; the
committed code, the schema under `schema/`, and `tests/fixtures/README.md`
win wherever a description disagrees.

## Layout

```
schema/                           the document schema: webprobe.kdl and
                                  the documents it imports
pkg/rs/webprobe-kdl/              the reader crate kdlith generates from
                                  the schema (never edited by hand)
pkg/rs/{plan,driver,lease,report,provider,ext}/
                                  the library crates
pkg/rs/solver/                    the solving step: the service
                                  client, the solve ledger and the pass
pkg/rs/driver/protocol/           the vendored CDP subset the driver's
                                  protocol module was generated from
tools/webprobe/                   the CLI binary and its browser manifest
tools/xtask/                      the dependency-boundary check (lockcheck)
pkg/es/{core,vitest}/             the TypeScript packages
tests/tools/                      the fixture harnesses and spikes
tests/fixtures/                   the fixture corpora; README.md is their
                                  format
context/                          the consumer module (usage, testing,
                                  extraction)
context.internal/                 this development module
map/, changelog/                  relmap's map and changelog records
CHANGELOG.md                      relmap's markdown rendering of changelog/
```

## Workspace conventions

- Edition 2024, `resolver = "2"`, `rust-version = "1.85"`, every
  third-party dependency exact-pinned (`=x.y.z`) in
  `[workspace.dependencies]`, and `Cargo.lock` committed.
- Every member crate inherits the workspace clippy lints through
  `[lints] workspace = true` and sets `autotests = false`.
- kdlith is the only first-party dependency, taken from its `main`
  branch in the root `Cargo.toml` (one source; `Cargo.lock` records the
  commit). webprobe never depends on a consumer, and the
  TypeScript packages depend on no other in-house repository.
- There are no unit tests: no `#[test]` or `#[cfg(test)]` anywhere.
  Behavior is verified by the fixture suites and the real-browser work
  tests, which run only when someone runs them; no hook runs tests.
- Commit subjects are conventional and lowercase, at most 72
  characters, with no body and no trailers.

## Rules every change keeps

- **Fail closed.** No degraded path exits 0. A missing or broken
  backend is an infrastructure exit, never a silent change of class; a
  run that checked nothing is never a pass; every elision is declared on
  the step that caused it.
- **Refuse before the lease.** Everything the plan can decide — schema
  errors, class and capability conflicts, host reads, vacuity — is a
  `vet` refusal before any browser is requested.
- **One limit table.** Every numeric bound the CLI enforces lives in
  `pkg/rs/plan/src/policy.rs`.
- **Declared capabilities.** What a backend can do is data in
  `pkg/rs/plan/src/declare.rs`, recorded from verified driver facts
  and never probed at run time (`reference/30_browser_classes.md`).
- **No product behavior.** webprobe ships no providers, prologues or
  product data; consumers plug in through providers and imported
  fragments.

## Verifying a change

- `relmap check`, run from the repository root, runs every check the
  map declares (`map/run.kdl` and the imported run libraries): clippy,
  rustfmt, the lockfile and `lockcheck`, `tsc` over each TypeScript
  package, the formatters, and the secrets scan. The node checks need
  `relmap install` first.
- `relmap test` builds the binary and the harnesses and runs the
  fixture suites (`fixtures`, `install-fixtures`, `lease-fixtures`,
  `solver-fixtures`).
  The real-browser suite (`drive`) is labelled `browser` and needs the
  managed installs (`webprobe browsers install`) on the host; its
  `solver-*` cases are the challenge pass's page side on a real chromium
  (the probe, the delivery, the reload), the vendor a stub on loopback,
  while the pass's decisions are the `solver-fixtures` cases. The
  `fixtures` harness lists its own cases, and relmap hands them out in
  batches that run side by side; `relmap test --case
  webprobe.fixtures::run/managed-full` runs one.
- A change to the document schema regenerates the reader crate in the
  same commit (`reference/20_kdlith_integration.md`).
- A behavior a consumer can see lands with its fixture and with the
  `context/` page that describes it.

## Where context belongs

Both context trees are committed and public, so both are written for
an outside reader.

- `context/` is the consumer module: invoking the CLI, writing work
  tests and scrapes, and reading results. It describes only what a
  consumer can observe, and a construct it shows that `webprobe vet`
  refuses is a defect in the page, not in the tool.
- `context.internal/` is for webprobe's own development: the crate
  layout, the decisions behind the behavior, and the kdlith
  integration, as two-digit numbered files under `reference/`.

## Read on demand

Under `context.internal/reference/`:

- the pipeline, each crate's role, and the document and run shape —
  `00_architecture.md`
- the decisions the CLI holds to, and what webprobe deliberately does
  not do — `10_decisions.md`
- how stdin reaches the kdlith reader, how imports are confined, and
  how the reader crate is regenerated — `20_kdlith_integration.md`
- why the class rule is what it is, how capabilities are declared, and
  the pinned engine builds — `30_browser_classes.md`
- the admission model behind the queue: budget, smoothing, hysteresis,
  bypass, learned peaks — `40_lease_queue.md`
- what webprobe takes on for loam (extraction mode, capture artifacts,
  meters, the session wire, the vet library, the schema contract) and
  the decisions that bind it — `50_loam_prerequisites.md`
- how `in-frame` enters a frame of another origin, and which guard holds
  there by what — `60_frames_of_other_origins.md`
- pre-port notes on this repository's development, dated and preserved
  verbatim where the current pages supersede them — `archive/`
