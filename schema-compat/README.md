# The compatibility corpus

The documents here are accepted under the schema's current major, the
`version="N"` every document under `schema/` declares (they must all
agree). `expect.txt` lists each with what vet must answer, and the
fixtures suite runs them as its `accept` category. `compat.lock.json`
records what that major promises. It was first written at version 2,
when this lint was added; nothing held the corpus to version 1. The
`webprobe.schema-compat` lint (`cargo run -p xtask -- compat`) holds
the tree to the lock:

- Within N, every locked file here stays present and byte-identical and
  every locked `expect.txt` row stays present. A new file or row fails
  until `cargo run -p xtask -- compat --update` locks it. Every file
  here is a corpus file, dotfiles included, except the top-level
  `README.md`, `expect.txt` and `compat.lock.json` and the notes,
  `notes/*.md`; a row must name a corpus file.
- The code lists under `tests/fixtures/vet/contract/` may only grow at
  their end.
- Editing or removing anything locked is a breaking change. It needs
  `version="N+1"` in every document under `schema/` and a note
  `notes/N+1.md` whose heading names `version N+1` and whose body says
  what broke and how a consumer migrates. Then `--update` opens the lock
  for N+1, in the same change.
- A change of the document format must not break a user unseen. Before
  a release that raises the schema's version, run the tests of each
  known user (takt, Pages, loam) against the new binary and schema, and
  check loam's use of the schema. From version 4 on, `notes/N.md` holds
  a `## Users tried` section with a line `- USER COMMIT: RESULT` for
  each, and the lint fails without it. The line starts `- ` at the
  margin and may wrap onto indented lines. The lint checks that the
  record is there, not that the result is true. It holds every note
  from 4 on to the list of today, so a user added later gets a line in
  the older notes too, saying what is known (`- USER COMMIT: added
  later, not tried against version N`). Search the owner's repositories
  for `use … webprobe.kdl … version=` too: a user that names the version
  is refused outright, and one that search finds belongs in the list
  (`USERS` in `tools/xtask/src/compat.rs`).
- A contract `contracts/X-K.schema.json` is compared with the baseline
  the lock holds for it. Additive means that every document valid
  under the baseline stays valid, and that a reader of the old major
  can ignore what is new. These changes are additive:
  - a changed annotation, and a new `$defs` entry;
  - an enum member added at the end;
  - a new optional property (or pattern) where the old schema left that
    key open (`additionalProperties` and `unevaluatedProperties` absent
    or `true`, or a schema the new property repeats), since a document
    using it was valid before. Its edge: where webprobe also reads a
    contract (the cookie jar, the session's inbound lines), a
    constrained property added under an open object refuses a document
    another tool wrote that happened to use that key with another type;
    webprobe accepts that as additive, by policy;
  - branches appended at the end of an `anyOf`;
  - branches appended at the end of a `oneOf` whose branches a
    discriminator tells apart: one property that every branch, old and
    new, in the baseline and in the new schema, requires in a schema of
    `"type": "object"` (only) and pins with a `const` string, read from
    the branch and the local `$ref`s it names; every string distinct,
    and the old branches keeping theirs. A document valid before
    carries an old branch's string, so it matches that branch and no
    other, the new ones included. Without such a property the append is
    breaking: a document valid before might match a new branch too, and
    a `oneOf` refuses a document two branches match.

  Each of these widens the subschema it is made in, and that widens the
  document only in a monotone place. So each is breaking in a
  non-monotone place: in the subschema of a `not` or an `if`, in the
  `contains` of a schema that also has `maxContains`, in a definition a
  `$ref` from any of those reaches (directly or through other
  definitions), and in a branch of a `oneOf` (or a definition a `$ref`
  from the branch reaches) unless that `oneOf` is told apart by a
  discriminator, as above, in both the baseline and the new schema.
  Where a `$ref` from a non-monotone place cannot be followed (not a
  `#/…` pointer, or the document embeds a resource with an `$id` below
  its root, against which `#/…` would resolve), every place counts as
  non-monotone, and a `oneOf` branch's `$ref` is not read for its
  discriminator. Branches both lists hold are compared pairwise by
  position, so a branch inserted before another, or a reorder, is
  found there; a branch removed, and an `allOf` or `prefixItems` entry
  added or removed, are breaking. Keywords the comparison does not
  descend into, `dependentSchemas` among them, are held equal as a
  whole: any change in them is breaking, even one that only widens.
  After an additive change `--update`
  raises the baseline. Anything else is breaking: leave `X-K` as it is
  and publish the change as `X-(K+1).schema.json`, with a note
  `notes/X-(K+1).md` whose heading names `X/K+1`. A new contract fails
  until `--update` records its baseline. Nothing but top-level
  `X-K.schema.json` files may sit under `contracts/`.
- The lock is written in one canonical form (keys sorted, two-space
  indent), and a lock in any other form fails until `--update` rewrites
  it.
- Where git can show the lock at the merge-base of `HEAD` with
  `origin/main`, and it is of the same major, the lock must hold all it
  held: so a lock edited by hand, or deleted and written again, is
  caught. A contract baseline must hold across a schema bump too: a
  contract's major is in its file name. Without git, without
  `origin/main`, or with no lock at the merge-base, the guard is skipped
  with a warning line on stderr (`xtask: compat: warning: …`), which the
  relmap action keeps in its log but does not count; with `origin/main`
  present but unreadable it fails.

`--update` rewrites the lock from the tree and refuses while the check
finds a break: it records additions and a bump, never a break. The
first lock is written with `cargo run -p xtask -- compat --init`, which
refuses when a lock exists, or when the base branch holds one. A
missing lock fails the check.
