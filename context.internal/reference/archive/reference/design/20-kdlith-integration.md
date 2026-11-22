Pre-port note dated 2026-10-21; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 20 — kdlith integration

webprobe's document schema is a kdlith schema definition, and its
reader is the crate `kdlith gen` emits from it, following kdlith's
`examples/repomap/` path (schema definition, profiles, data document,
generated crate, thin consumer binary). See `kdlith/docs/dialect.md`.
Ratified at the 2026-10-21 design gate (`10-decisions.md`).

## Stdin (ratified)

kdlith's path reader resolves `import` relative to the entry path. Its
public `read_sources` (in-memory `Source`, landed at `d7ac47a`) fails
closed on imports (`KDLITH-IMP001`) and has no explicit resolution
root, so it cannot serve import-bearing documents yet.

webprobe therefore:

1. reads stdin itself, fully and bounded (overflow = infra 4);
2. picks the document root `R`: `--root` → header `root` → cwd;
3. persists the bytes to `<run>/input.kdl` and records the digest
   **before** vet and before any lease (persist failure = infra 4);
4. has kdlith read a root-anchored copy, so imports resolve against
   the caller's tree and provenance names a real path.

Revisit when kdlith gains an import root for in-memory sources
(webprobe's upstream ask: kdlith `an uncommitted work record`).
Re-verify kdlith line numbers before citing them; kdlith moves.

## Imports and fragments (ratified)

`import "path.kdl" as=alias`, depth 1 (fragments may not import),
resolved under `R`. Paths are `HostPath`: `.`/`..` segments and
absolute paths are refused at bind; realpath containment is checked
plan-side (kdlith has no import confinement — upstream ask
`19-17-kdlith-no-import-confinement.md`).

## Pinning (ratified, a design decision)

Git-revision pin of `github.com/ludvigalden/kdlith`, the literal value
fixed at workspace creation (that day's HEAD) with full re-validation;
a bump is a deliberate change. HEAD moved `df876d9` → `3cca6c3` →
`b4d74a4` → `d7ac47a` → `fc763b2` during design; `87f1799` added
numeric min/max bounds, so the wait-cap bounds can move into the
schema (plan refusals stay as belt and braces). `kdlith gen` packaging
cannot emit a git dependency (`Sibling`/`Path`/`Registry` only); the
workspace root owns the git pin. The checkout at
`the kdlith checkout` (`b65d469`) is stale and never used.

## Known upstream gaps the design works around

Numeric `${var}` interpolation, node declaration metadata, property
exclusivity (screenshot one-of) — all plan-side for now; filed in
kdlith `an uncommitted work record`. Later fail-open linking bugs in
reference types (the earlier finding report, the earlier finding report) do not affect the schema as drafted
(one reference type, its own domain); re-check at the pin.
