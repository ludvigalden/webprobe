# xtask

Repository maintenance tasks for webprobe. Each task is run by hand
from the workspace root; none is wired into a hook.

```sh
cargo run -p xtask -- lockcheck   # dependency-boundary check
cargo run -p xtask -- docfacts    # usage docs against the code's defaults
cargo run -p xtask -- compat      # the schema compat corpus and contracts against their lock
cargo run -p xtask -- compat --update             # rewrite the lock; never records a break
cargo run -p xtask -- compat --init               # write the first lock; refused when one exists
cargo run -p xtask -- compat-cases tests/fixtures/schema-compat-check
```

## lockcheck

kdlith is the only first-party dependency. The check fails unless:

1. every git dependency of the root manifest is
   `https://github.com/ludvigalden/kdlith` with `branch = "main"`, and
   `Cargo.lock` has exactly one `git+` source, kdlith's main at the full
   commit it resolved (one kdlith source, so a consumer that also takes
   kdlith from main links one kdlith);
2. no path dependency resolves outside the workspace root: every
   source-less package in the lock is a workspace member, and every
   `path =` in a member manifest stays under the root;
3. `Cargo.lock` never mentions a shared playwright browser cache or any
   out-of-model browser source;
4. the shipped `webprobe` package's dependency closure contains no
   workspace member under `tests/`, so the fixture harness and the
   report replay tool can never reach a release.
5. the portable packages `webprobe-vet` and `webprobe-plan`, which an
   embedding host builds for any target (`wasm32-wasip1` included),
   reach none of `webprobe-driver`, `webprobe-lease`,
   `webprobe-provider`, `webprobe-ext`, `libc` or `ureq` in their
   dependency closure. The lock lists dependencies without their target
   conditions, so the edges a portable target never takes are
   skipped: `cpufeatures` -> `libc` (aarch64 Linux and Apple only) and
   `kdlith-runtime` -> `rustix` (Linux and Android only). A
   finding names the shortest path that reaches the crate.

## docfacts

The usage docs state the class default reservations. The check reads
`Class::default_mem_mib` and `Class::default_millicores` in
`pkg/rs/lease/src/reserve.rs` as text and fails unless
`queueing_and_leases.md` contains the sentence they render to, for
example `full 640 MiB and 1.25 cores, light 64 MiB and 0.3 core`.

## compat

The schema-version promise, against `schema-compat/compat.lock.json`.
`--root DIR` checks another tree laid out like the repository. The
rules are in `schema-compat/README.md`. Findings go to stderr as
`xtask: compat: …`, and a growth guard skipped or without a base lock
as `xtask: compat: warning: …`, which does not fail the run.
`compat-cases DIR` runs the check over the cases under DIR: each
directory but `base` lays its `tree/` over a copy of `base/`, and its
`case.txt` lists, in order, `remove PATH`, `apply DIR` (lay the case's
DIR over the tree), `commit` (commit the tree to a repository of its
own and point `origin/main` at it) and the steps (`check pass|fail`,
`update pass|refuse`, `init pass|refuse`), each followed by
`finding TEXT` or `note TEXT` lines that a finding or note of that step
must contain. It prints `case NAME ok|FAIL`.
