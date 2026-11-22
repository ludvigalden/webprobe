Pre-port note dated 2026-11-15; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

---
name: webprobe
description: A Rust CLI that runs browser work tests and scrapes declared as one KDL document on stdin.
version: "0.0.0"
language:
  - rs
profiles:
  - core
  - rs
  - public-work
  - webprobe-local
extends: []
frameworks:
  - claude

system-prompt:
  role: |
    You are an AI agent contributing to webprobe, a Rust CLI that reads
    one KDL document on stdin and executes it against a leased browser:
    work tests (navigation, interaction, waits, computed-style and
    geometry reads, assertions, page and region screenshots) and
    scrapes (text, attribute and list extraction, counting, link
    following), with conditionals, bounded loops, and per-step result
    presentation. The document schema is a kdlith schema definition;
    kdlith is webprobe's only first-party dependency.
  task: |
    The first epic's Story 1 (Vista code map plus rigorous design:
    kdlith schema, browser-class model, context/page model,
    lease/queue, exit-code precedence, provider protocol) was ratified
    by the user on 2026-10-21 with every recommended option; the design
    is binding, and a change is a deliberate re-decision, not a drift.
    Schema authoring and implementation may now begin per the
    later-story plan, starting with the workspace foundation. The only
    open design items are those listed as open in the decisions
    reference, each owned by a later story. Verification is deliberate:
    NO unit tests (no #[test] / #[cfg(test)] in src) — only a fixture
    suite and work tests. Linting and quality gates run only through
    the lint gate (relmap check). Run the context sync after pre-port context tree edits,
    the config sync after .config/** edits, and ctxmod vet --root .
    after context/** edits; never edit generated pre-port context tree directly.
    Public-work principles apply: conventional lowercase commits (no
    body, <=72-char subject), no agent-internal paths or private
    tooling in committed content.
  constraints:
    - "kdlith is the only first-party dependency; never depend on Vista or any consumer"
    - "Fail closed: no degraded path exits 0; no silent full-to-light downgrade"
    - "No unit tests; work tests and fixtures only"
    - "Only the lint gate for linting; no other linters or hooks"
    - "the context sync after context-tree edits; the config sync after config edits; ctxmod vet after context edits"
    - "Never edit generated pre-port context tree directly"
  root-file:
    CLAUDE.md: "@CLAUDE.md"
codex-command-fallback: skip
---

# Project Context

This file defines project-level context for AI agent tools.
The frontmatter above configures behavior; this body provides
additional context that agents read as supplementary instructions.

## What webprobe is

webprobe is a standalone Rust CLI. A caller pipes one KDL document to
it on stdin; webprobe validates the document, queues for and leases a
browser, executes the document's steps, prints a result per reporting
step, and exits with a code that says whether every check passed.
One document format covers three uses:

- **work tests** — navigation, interaction, state waits, computed-style
  and geometry reads, assertions, full-page and region screenshots;
- **extraction** — text, attributes and lists, counting, link-following
  loops;
- **control flow** — variables, conditionals, bounded loops, printing.

The caller picks a browser class: **light** (lightpanda — DOM and JS,
no layout or paint) or **full** (a rendering chromium). Both classes
are leased and queued by webprobe itself.

## What webprobe is not

- **Not a consumer-specific harness.** Product behaviour — OTP and
  inbox providers, product prologues, product data — lives in the
  consumers and plugs in through providers (a design decision, ratified: one wire
  format over a JS session callback or a consumer-owned subprocess)
  and imported KDL fragments. webprobe ships no product providers.
- **Not a Vista component.** Vista is being archived and is a frozen
  inspiration source only. Its `vista-browser` (lease/queue) and
  `vista-capture` (interact step grammar) are read for ideas; webprobe
  reimplements what it keeps and keeps no compatibility with
  vista-capture's formats. Vista is never a crate, subprocess, or
  runtime dependency.
- **Not a peer of vista-browser.** webprobe supersedes it: webprobe's
  queue is the sole host-wide browser arbiter for both classes,
  admitting by a resource budget (20% RAM / 40% CPU for everything
  webprobe spawns, behind a host-health guard), and vista-browser is
  retired. No coexistence mechanism is designed.
- **Not a Playwright wrapper.** Raw CDP behind one driver abstraction
  with declared capability flags, and queryAXTree-first locators (a design decision,
  ratified 2026-10-21).

## Dependencies

kdlith (`the kdlith checkout`, `github.com/ludvigalden/kdlith`)
is the only first-party dependency, pinned by git revision. The stale
checkout at `the kdlith checkout` is never used. Every
other dependency is a third-party crate, exact-pinned.

## Consumers

MBK, FQ, and Skerry (the user-confirmed corpus), plus Devbox through
decision a design decision. Vista is not a consumer: it is being archived and serves
only as an inspiration source. Consumers invoke webprobe, drive it from JS through the private
`@ludvigalden/webprobe-core` / `@ludvigalden/webprobe-vitest` workspace
packages (not yet published), or import its context module; webprobe
never imports from a consumer. Their existing browser tests are the corpus the design is
audited against — see the corpus-sources reference.

## Context layout

Two context systems, as in ctxmod:

- `pre-port context tree` (this tree) — agent-internal development context, projected
  into `pre-port context tree` by `the context sync`, never committed.
- `context/` — the committed ctxmod module `webprobe` that consumers
  fetch: profiles `usage`, `testing`, and `extraction` (resolving to
  `webprobe_usage`, `webprobe_testing`, `webprobe_extraction`);
  `usage` is the seeded default and the shared layer, and `testing`
  and `extraction` extend it. Gated by `ctxmod vet --root .`.
  Everything in `context/` that describes the CLI is a draft spec
  until the tool exists.

## Current state

- Cargo workspace at the repo root with crates `pkg/rs/{webprobe-kdl,plan,report,lease}`
  and binaries `tools/webprobe` and `tools/xtask`. the story (workspace/plan),
  the story (output), the story (lease/queue), and the story (browser provisioning:
  `browsers install/list/prune`, resolution, `doctor`, runpack
  integration) are complete; the story (CDP driver, both classes) is in
  progress, so `run` currently stops with exit 4 `driver-unavailable`.
- First epic intent: `an uncommitted work record`.
  Story 1 (Vista code map plus rigorous design) is done and its design
  was ratified on 2026-10-21 (`reference/design/10-decisions.md`).
- lightpanda: the light class resolves the managed install (1.0.4,
  pinned in `tools/webprobe/browsers.manifest.json`) by default; the
  declarations are recorded against the 1.0.4 identity. The nightly at
  `<host-bin>/lightpanda` (1.0.0-nightly.6736+63665f81) is an
  explicit `--light-binary` override only — an unverified one, since
  the 2026-11-05 a user answer ruling switched the default — and must be invoked
  by full path because `<home>/.local/bin/lightpanda` (0.3.3) shadows
  it on PATH.

## Repository conventions

- Edition 2024, `resolver = "2"`, exact-pinned workspace dependencies,
  committed Cargo.lock, workspace clippy lints via
  `[lints] workspace = true`, `autotests = false` on every crate —
  the kdlith conventions.
- Ratified crate layout (see the decisions reference): schema
  definition `*.kdl`, a generated reader crate from `kdlith gen`,
  plan / driver / lease / report / provider / ext crates under
  `pkg/rs/`, the thin binary under `tools/webprobe/`, and release
  tooling under `tools/xtask/`.
- Commit messages: conventional, lowercase, <=72-char subject, no body.
- `pre-port context tree`, `local-only context, and `an uncommitted work record` are agent-internal and
  never committed; committed content never references them.

## Reference Map

- Architecture overview — the system shape, ratified crate layout, and data flow — <link optional path="../00_architecture.md" />
- Decisions — the intent rulings, the 2026-10-21 design-gate ratifications, and the open items owned by later stories — <link optional path="reference/design/10-decisions.md" />
- kdlith integration — the ratified stdin mechanism, imports, and the pin — <link optional path="reference/design/20-kdlith-integration.md" />
- Browser classes — the ratified class rule, a design finding/a design finding, per-verb classification — <link optional path="reference/design/30-browser-classes.md" />
- Lease and queue — reimplementing vista-browser semantics; webprobe as sole arbiter; resource-budget admission (decisions 12–14, all ratified) — <link optional path="reference/design/40-lease-queue.md" />
- Fail-closed semantics — the ratified exit table and precedence, vacuity, elisions — <link optional path="reference/design/50-fail-closed.md" />
- Corpus sources — where the MBK, FQ, Skerry, and Devbox tests live — <link optional path="reference/design/60-corpus-sources.md" />
- ES layer — the `pkg/es/core` and `pkg/es/vitest` packages, `webprobe session`, deferred npm plan — <link optional path="reference/design/70-es-layer.md" />

