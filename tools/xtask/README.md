# xtask

Repository maintenance tasks for webprobe. Each task is run by hand
from the workspace root; none is wired into a hook.

```sh
cargo run -p xtask -- regen           # rewrite pkg/rs/webprobe-kdl
cargo run -p xtask -- regen --check   # fail on any drift
cargo run -p xtask -- lockcheck       # dependency-boundary check
cargo run -p xtask -- manifest        # rebuild the browser manifest (network)
cargo run -p xtask -- manifest --check  # check its form offline
```

## regen

`pkg/rs/webprobe-kdl` is the typed document reader that kdlith's schema
code generator produces from `schema/webprobe.kdl`. The task runs the
generator library at the kdlith revision the workspace pins, so the
crate always matches the engine it compiles against.

The generator can name its kdlith dependencies only as sibling path
crates, as paths under a given root, or as registry versions. It cannot
name a git dependency, and kdlith is not on a registry. A path root
would bake a machine-local checkout into the committed manifest. So the
generator runs in its sibling form and the task normalizes the output:

- each `kdlith-<name> = { path = "../<name>" }` becomes
  `kdlith-<name> = { workspace = true }`, so the root manifest owns the
  single git pin;
- the crate's own `[lints.clippy]` table becomes the workspace lints
  opt-in (`[lints]` with `workspace = true`);
- every generated `.rs` file is passed through the toolchain's
  `rustfmt` (edition 2024), so the committed crate passes the format
  gate as generated.

Each manifest rewrite must match exactly the shape it expects; a
generator whose output changes shape fails the task rather than being
half-normalized. Vendoring a copy of kdlith in the sibling layout was
rejected because it duplicates the pinned source in the tree.

`--check` regenerates in memory and fails on any file that is missing,
differs, or is not part of the generated crate. Never edit the crate by
hand; change the schema and rerun `regen`.

## lockcheck

kdlith is the only first-party dependency. The check fails unless:

1. `Cargo.lock` has exactly one `git+` source, and it is
   `https://github.com/ludvigalden/kdlith` at the revision the root
   manifest pins;
2. no path dependency resolves outside the workspace root: every
   source-less package in the lock is a workspace member, and every
   `path =` in a member manifest stays under the root;
3. `Cargo.lock` never mentions a shared playwright browser cache or any
   out-of-model browser source;
4. the shipped `webprobe` package's dependency closure contains no
   workspace member under `tests/`, so the fixture harness and the
   report replay tool can never reach a release.

## manifest

`tools/webprobe/browsers.manifest.json` lists every browser build
webprobe can install, and the binary embeds it. Each entry pins one
URL, its size and its sha256. Nothing is resolved at install time, and
no entry names `latest`.

The task downloads every artifact once and computes its sha256 itself,
because Chrome for Testing publishes none. It then cross-checks each
download against a second upstream source:

- Chrome for Testing: the GCS `x-goog-hash` md5 of the object, and the
  version's own download listing;
- lightpanda: the GitHub release asset's `digest` and `size`.

It also confirms that the Playwright CDN answers the linux-arm64 build
with a redirect to the same object, as the provenance records. A
mismatch or an unreachable source fails the task, names the artifact,
and writes nothing. The output is canonical (keys in schema order,
entries sorted), so a rebuild of the same versions on the same UTC date
is byte-identical.

`--check` downloads nothing. It requires every field, a sha256 of 64
lower-case hex digits, a positive size, an https URL equal to the
pinned artifact URL, no `latest`, no duplicate `(kind, os, arch,
version)`, and the canonical text. `--file` checks another file; the
fixtures under `tests/fixtures/manifest` use it. To change a pin, edit
the version constants in `src/manifest.rs` and rerun the task.
