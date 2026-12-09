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
- A contract `contracts/X-K.schema.json` is compared with the baseline
  the lock holds for it. Additive means "an unknown key a reader
  ignores": a new optional property (or pattern) is additive only where
  the old schema left that key open (`additionalProperties` and
  `unevaluatedProperties` absent or `true`, or a schema the new property
  repeats), since a document using
  it was valid before. Its edge: where webprobe also reads a contract
  (the cookie jar, the session's inbound lines), a constrained property
  added under an open object refuses a document another tool wrote that
  happened to use that key with another type; webprobe accepts that as
  additive, by policy. A new `$defs` entry, an enum member added at the
  end and a changed annotation are additive too, and `--update` then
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
