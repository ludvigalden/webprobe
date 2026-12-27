# kdlith integration

webprobe's document schema is a kdlith schema definition, and its
reader is the crate `kdlith gen schema` emits from it. kdlith is the
only first-party dependency.

## The schema and the reader

- `schema/webprobe.kdl` is the entry document (`schema webprobe
  version="3"`). It imports one document per vocabulary area (header,
  structure, values, flow, navigation, interaction, waits, reads,
  checks, capture, network, escape, providers, audit) and holds the
  shared scalars, the comparison form, the profiles, and the fragment
  reference type.
- `pkg/rs/webprobe-kdl/` is generated and never edited by hand. Its
  `kdlith-manifest` lists the generator-owned paths and records the
  generator, the crate name and the definition; the generated
  `Cargo.toml` names each kdlith crate `{ workspace = true }`, so the
  root manifest's git dependency is the one source of kdlith.
- A schema change regenerates the reader in the same commit, with the
  kdlith release `map/repo.kdl` pins, which is the one `Cargo.lock` holds:

  ```sh
  kdlith gen schema --root schema --out pkg/rs/webprobe-kdl \
    --crate webprobe-kdl --kdlith-workspace schema/webprobe.kdl
  ```

  The same command with `--check` writes nothing and reports drift.
  The `webprobe.reader` action runs that check in `relmap check`, and
  `relmap fix` regenerates. The crate's layout is the generator's, so
  `rust.rustfmt` passes over `pkg/rs/webprobe-kdl/`.
- The plan crate reads the reader's typed items and refuses what the
  plan rules exclude. Constraints kdlith cannot express yet — numeric
  `${var}` interpolation, property exclusivity such as a screenshot's
  one-of targets — are enforced plan-side.

## Version and compatibility

Every schema document opens `schema webprobe version="N"`, all with the
same N; the build refuses to compile a tree whose documents disagree.
N is the schema's published version: `webprobe schema --list`, the
session's `hello`, `capabilities` and `webprobe --version --json` carry
it as `schema_version`, beside `schema_digest`, the canonical tree
digest of the documents (below). The policy a consumer may rely on:

- **N changes only on a breaking change**, and a breaking change is one
  that makes a document accepted under N refused or read differently
  under N+1.
- **Within N the schema grows additively and nothing else.** Allowed: a
  new optional property, a new node, a new enum member added at the end
  of its list, a new refusal code. Never: a node, property, enum member
  or code removed, renamed, retyped or made required, a default
  changed, or a member inserted before another.
- **A deprecation stays accepted for one major.** A construct declared
  deprecated in N is still accepted throughout N and may be removed
  only by N+1.
- **Refusal-code spellings and exit codes are part of the contract.**
  The plan's `Code::ALL` spellings and the exit each maps to are fixed
  within N; a fixture compares them with a committed list and fails when
  a spelling changes. A new code is added at the end of the table.
- **A new N is tried on its users before it is released.** takt's and
  Pages' own tests run against the new binary and schema, and loam's use
  of the schema is checked. From 4 on, `schema-compat/notes/N.md` has a
  `## Users tried` section naming each with the commit tried and the
  result, and the lint fails without it. Also search the owner's
  repositories for `use … webprobe.kdl … version=`: a user that names
  the version is refused outright.
- **The compatibility corpus proves the first rule.** `schema-compat/`
  holds the documents accepted under the current N; a fixture asserts
  each one stays accepted. A change that needs a corpus document edited
  is a breaking change and so needs N+1. It ships beside the schema,
  not inside it: loam pins `path="schema"` at a tree digest, so
  `schema/` holds exactly the published files and `schema --digest`
  equals the digest of that directory (a fixture compares them).
- **The digest changes on every schema change**, additive or not. A
  consumer pins a revision and a digest and compares `webprobe schema
  --digest` against the pin. A newer revision within N accepts every
  document an older one accepted, so moving the pin forward inside N is
  safe; moving it to N+1 reads the note first.
- **JSON contracts carry their major in the file name**,
  `contracts/X-K.schema.json`. A breaking change to one publishes
  `X-(K+1).schema.json` beside it, with a note. A new property is
  additive only in an open object, one that allows unknown keys; a
  reader ignores keys it does not know.
- **A lint holds the corpus to its major.** `schema-compat/compat.lock.json`
  records N, the sha256 of every corpus file, the rows of its
  `expect.txt`, the committed code lists and a baseline of each
  `contracts/X-K.schema.json`. The `webprobe.schema-compat` lint
  (`xtask compat`) fails when a locked file or row is edited or removed,
  or a code list changes other than at its end, unless `version=` is
  N+1 and `schema-compat/notes/N+1.md` records what broke; it fails a
  contract change that is not additive unless it is made as `X-(K+1)`
  with its note. `cargo run -p xtask -- compat --update` then rewrites the lock (`--init` creates a first one), and
  refuses to record a break. The rules are in `schema-compat/README.md`;
  the cases under `tests/fixtures/schema-compat-check/` prove them.
  The `schema-compat` action runs the lint and `schema-compat-cases`
  runs the cases; the fixtures lane proves the locked documents are
  still accepted. The check reaches only the corpus, the code lists
  and the contracts. A schema edit that no corpus document exercises
  passes every check, so widening the corpus widens the guarantee.

The versions so far:

- **1** (8 December 2026): the first published schema. It promised
  additive-only changes, and nothing yet checked the promise. It was
  superseded about seven hours later.
- **2** (9 December 2026): vet refuses a scalar operator (`eq`, `lt`,
  `contains`, …) over a bare reference to a read that always binds a
  record (`cls`, `box`, `style`, `overflow-x`, `hit-test`, `natural`,
  `http`, `response`) or a list (`list`, `storage`, `console`,
  `stability`, the audits, `cookies` without a name, the `all=#true`
  reads) as `list-compare-mode`; under 1 such a document was accepted
  and failed at run time. The corpus document `hover-pill-matrix.kdl`
  now compares `${shift.cls}`. And the poll or pass whose `until` held
  in a `retry-until` or `repeat … until` binds its names after the
  loop, so a later binding of the same name is `rebinding` where it was
  a fresh name under 1. Version 2 is the first breaking change; the
  note `schema-compat/notes/2.md` records it. The lock and lint came after it: the first lock was
  opened at version 2, by a later change.
- **3** (27 December 2026, with kdlith 0.14.0): vet refuses a children
  block that holds no node on a node that takes none
  (`KDLITH-BND005`), which kdlith has refused since 0.9.0, and an
  unquoted value ending in `:` that `//` cuts short
  (`value-cut-by-comment`, webprobe's own check, since kdlith reports the cut only when a reading
  fails for another reason). The note is `schema-compat/notes/3.md`.

The digest is kdlith's canonical tree digest, `sha256:<hex>` over one
line per file, `<hex sha256 of the bytes>  <name>\n`, in the byte order
of the names (`kdlith sources list` prints it for a directory source).
One function in `pkg/rs/vet/src/schema.rs` computes it, and `schema
--digest`, `hello.schema`, `capabilities.schema_digest`, `--version
--json` and the vet report all state its value. It moves with any byte
of any document, so it identifies a build's schema exactly, where
`schema_version` identifies what a consumer may rely on.

## The schema tree

The 15 documents are one tree and name each other from its root:
`import "/header.kdl"`, never a sibling-relative path. The same tree
resolves identically from the directory `webprobe schema --out DIR`
writes (a consumer's `--source webprobe=DIR`), from a named kdlith
source, and from `SourceTree::embedded`, which is how the binary and
`webprobe-vet` load it: `Schema::builtin()` compiles the embedded tree
once per process as the named source `webprobe`, anchoring its entry at
the source's root, with no file written. A path load of
`schema/webprobe.kdl` therefore needs the tree's root as the project
root (`--root schema`); the regeneration command below says so.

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

## The source

The `kdlith-*` crates come from kdlith's `main` branch (`branch = "main"`
on `github.com/ludvigalden/kdlith` in the root `Cargo.toml`): the owner's
repositories always take each other from main, with no pin. `Cargo.lock`
records the commit main resolved to, and `cargo update -p kdlith-engine`
moves it to main's head. `lockcheck` fails unless every git dependency in
the root manifest is kdlith from `main` and `Cargo.lock` holds exactly one
git source, kdlith's main at a full commit, so a crate that links
webprobe-vet beside kdlith (loam) builds one kdlith when it names main too.
Moving the lock re-runs the fixture suites. The generator is the kdlith
release `map/repo.kdl` pins for `core.kdlith`, and nothing checks it
against the lock: move both together, then `relmap fix`, and `relmap
check` reports any drift between the reader and what that release
generates.
