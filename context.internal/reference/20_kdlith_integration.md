# kdlith integration

webprobe's document schema is a kdlith schema definition, and its
reader is the crate `kdlith gen schema` emits from it. kdlith is the
only first-party dependency.

## The schema and the reader

- `schema/webprobe.kdl` is the entry document (`schema webprobe
  version="0"`). It imports one document per vocabulary area (header,
  structure, values, flow, navigation, interaction, waits, reads,
  checks, capture, network, escape, providers, audit) and holds the
  shared scalars, the comparison form, the profiles, and the fragment
  reference type.
- `pkg/rs/webprobe-kdl/` is generated and never edited by hand. Its
  `kdlith-manifest` lists the generator-owned paths and records the
  generator, the crate name and the definition; the generated
  `Cargo.toml` names each kdlith crate `{ workspace = true }`, so the
  root manifest's git pin is the one source of the kdlith revision.
- A schema change regenerates the reader in the same commit, with the
  kdlith built at the revision the root `Cargo.toml` pins:

  ```sh
  kdlith gen schema --root . --out pkg/rs/webprobe-kdl \
    --crate webprobe-kdl --kdlith-workspace schema/webprobe.kdl
  ```

  The same command with `--check` writes nothing and reports drift.
  No action in `map/run.kdl` runs that check today, so it is a manual
  step.
- The plan crate reads the reader's typed items and refuses what the
  plan rules exclude. Constraints kdlith cannot express yet — numeric
  `${var}` interpolation, property exclusivity such as a screenshot's
  one-of targets — are enforced plan-side.

## Stdin

kdlith's path reader resolves `import` relative to the entry file. Its
in-memory `read_sources` resolves only `$name/` locations and fails
closed on any other, so it cannot serve a stdin document that imports
fragments from the caller's tree. webprobe therefore:

1. reads stdin itself, fully and bounded (`INPUT_MAX_BYTES`, 1 MiB;
   more is refused with `input-too-large`);
2. picks the document root: `--root`, then the header's `root`, then
   the working directory;
3. persists the bytes to `<run>/input.kdl` and records their digest
   before vet and before any lease;
4. has kdlith read a root-anchored copy (`tools/webprobe/src/input.rs`),
   so imports resolve against the caller's tree and provenance names a
   real path, and removes the copy afterwards.

The schema text, its digest and its compile live in the vet library
(`pkg/rs/vet/src/schema.rs`); the binary writes the documents to a
private directory and compiles them per read, and the library's
`Reader` hook is how a reading reaches `vet`. Revisit this when kdlith
gains an import root for in-memory sources: the pin bump that brings
`Source.home` and embedded source trees moves the schema load and the
read in memory inside the library, behind the same `Reader` and
`VetRequest`.

## Imports and fragments

`import "path.kdl" as=alias` is depth 1: an imported document may hold
only fragments and may not import. Paths are host paths: `.`/`..`
segments and absolute paths are refused at bind, and kdlith confines
nothing, so the plan checks realpath containment under the document
root. The refusals are `import-escapes-root`, `import-depth`,
`import-not-fragment`, `import-repeated` and `import-count`; the bounds
(`IMPORT_MAX_COUNT`, `INCLUDE_MAX_DEPTH`) are in
`pkg/rs/plan/src/policy.rs`.

## The pin

The `kdlith-*` crates are pinned by git revision of
`github.com/ludvigalden/kdlith` in the root `Cargo.toml`, and
`lockcheck` fails unless `Cargo.lock` has exactly that one git source
at that revision. A bump is a deliberate change that regenerates the
reader and re-runs the fixture suites.
