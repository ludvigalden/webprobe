# xtask

Repository maintenance tasks for webprobe. Each task is run by hand
from the workspace root; none is wired into a hook.

```sh
cargo run -p xtask -- regen           # rewrite pkg/rs/webprobe-kdl
cargo run -p xtask -- regen --check   # fail on any drift
cargo run -p xtask -- lockcheck       # dependency-boundary check
cargo run -p xtask -- manifest        # rebuild the browser manifest (network)
cargo run -p xtask -- manifest --check  # check its form offline
cargo run -p xtask -- cdp             # rewrite pkg/rs/driver/src/protocol
cargo run -p xtask -- cdp --check     # fail on any drift
cargo run -p xtask -- cdp --vendor    # re-extract the subset (network)
cargo run -p xtask -- release         # build + package the release archive
cargo run -p xtask -- release --check # validate the release surface offline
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
differs, or is not part of the generated crate. The generator version
alone is not drift, the same rule kdlith's own `gen --check` applies:
the committed `kdlith-manifest` keeps its `#@ generator` line, and the
crate manifest keeps its `[package]` version while that equals the
version the line records, so a kdlith upgrade that changes nothing else
passes. Never edit the crate by hand; change the schema and rerun
`regen`.

## cdp

`pkg/rs/driver/src/protocol` is the CDP protocol module tree generated
from the vendored subset under `pkg/rs/driver/protocol`. The subset —
which domains, commands, events and types — is defined in one place,
the allowlist in `src/cdp/subset.rs`; a domain's types are the `$ref`
closure of its commands and events.

`cdp` works offline from the vendored files; `cdp --vendor` first
re-downloads the two pinned upstream files, verifies their sha256, and
re-extracts the subset. A hash mismatch, an unreachable source, a name
allowlisted but missing upstream, a `$ref` that leaves the vendored set,
a domain in a vendored file that the allowlist does not name, a
non-canonical vendored file, an unknown shape, or a
`lightpanda-methods.txt` line naming an unvendored method fails the
task and writes nothing. `cdp --check` runs every validation and
compares with the committed module tree without writing. Never edit
`src/protocol/` by hand; change the allowlist and rerun `cdp`. The
provenance of the vendored files is in
`pkg/rs/driver/protocol/README.md`.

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

## release

`release` builds the `webprobe` binary in the release profile and
packages it under cargo's target directory (`dist/`): the deterministic
`webprobe-<version>-<triple>.tar.gz`, its `.sha256` sidecar, and the
rendered Homebrew formula for the channel the version routes to.

The version is the workspace's own version (the task inherits it), and
the built binary must answer `--version` with it — a binary naming
anything else never ships. The channel comes from the version's shape:
plain `MAJOR.MINOR.PATCH` is stable and renders `formulae/webprobe.rb`;
`-beta.N` is beta and renders `formulae/webprobe-beta.rb`. A release
touches exactly one formula; stable publishes from `main`, beta from
`beta`.

The archive is byte-deterministic: one `webprobe` entry, mode 0755,
uid/gid 0, the release commit's committer timestamp as mtime, and a
pinned gzip level — the same commit packs to the same checksum.

The task stops at packaging. Tagging, pushing, the GitHub release, and
the tap update (`ludvigalden/homebrew-webprobe`, created by the owner
at the first tagged release) are operator actions; the task performs
none of them.

`--check` validates offline: the version shape, the resolvable host
triple, and both formula templates' marker slots. `--target TRIPLE`
builds for an explicit rustc target (the darwin cross legs,
`aarch64-apple-darwin` and `x86_64-apple-darwin`); a host without the
target's toolchain fails the build loudly. No darwin artifact has been
produced or verified — the legs are established, not executed, until a
macOS build host runs them.
