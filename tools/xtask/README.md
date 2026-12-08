# xtask

Repository maintenance tasks for webprobe. Each task is run by hand
from the workspace root; none is wired into a hook.

```sh
cargo run -p xtask -- lockcheck   # dependency-boundary check
cargo run -p xtask -- docfacts    # usage docs against the code's defaults
```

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
