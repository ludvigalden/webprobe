---
description: >-
  How the webprobe binary is distributed: building from source, the
  managed-host build cache, release lines and channels recorded in the
  repository's changelog, host-local registration, and the
  administrator recipe for the shared queue directory. No crates.io
  publishing.
binds_to_depth: main...
---

# Distribution

webprobe ships as a single binary built from the repository. There is
no crates.io publishing, by decision: source builds, the managed-host
build cache below, and the archives each release publishes are the
whole distribution surface.

## Building from source

```sh
cargo build --release -p webprobe
install -m 0755 target/release/webprobe "${HOME}/.local/bin/webprobe"
```

The version the binary answers is the repository's own version:
`webprobe --version` prints the version relmap reports for the
webprobe component when the build could ask a relmap, else the Cargo
version, followed by the git commit it was built from as build metadata
(`+g<12 hex>`, or `.g<12 hex>` after metadata the version already has).
The commit is the HEAD of the source tree's own repository and does not
reflect uncommitted changes; a build outside a git work tree prints the
version alone. `webprobe --version --json`, the cache key and the other
records carry the version without the commit.

## Releases and channels

The `map/` declaration names the release lines — `webprobe` for the
shipped binary and the crates it is built from, `es` for the
TypeScript packages consumers install from this repository's git tags
(`reference/js_packages.md`) — their channels, stable and beta, the
tag each release cuts (`v<version>` and `es-v<version>`), and what
each release ships. The `changelog/` records hold what each release
contains, and `relmap decide` says whether a line needs one.

Releases are published by relmap's reusable workflow
(`.github/workflows/relmap.yml`), never by hand. On a push to main
whose checks and tests pass, it asks `relmap decide` what to release
and, one release after another in decide's order, builds the
release's files from its release commit, mints the annotated tag at
that commit and publishes the GitHub release:

| Line       | Tag              | Ships                                                                                                                                    |
| ---------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `webprobe` | `v<version>`     | `webprobe-<version>-x86_64-unknown-linux-gnu.tar.gz` and `webprobe-<version>-aarch64-unknown-linux-gnu.tar.gz`, with `SHA256SUMS`, on the GitHub release |
| `es`       | `es-v<version>`  | the source at the tag, which consumers install from git; the tag alone, with no GitHub release                                           |

Each archive holds `webprobe` at its top level and nothing else; it is
built on a hosted runner of its own architecture, on the oldest Ubuntu
image, so the binary asks for no newer glibc than that image has, and
it is kept only when the binary unpacked from it answers `webprobe
--version` with the release's version and the commit it was built from. No musl archive is built: the
browsers webprobe installs are glibc builds. No Homebrew tap exists;
until the owner creates one, installation is from source or from an
archive.

## Footprint for hosts

What a host that embeds webprobe (a sandbox that offers a `browser`
tool) needs to know, in one place. Read it from the host with
`webprobe capabilities --format json` (`cli_invocation.md`).

- **Linux only for the lease.** A lease needs Linux cgroups. macOS has
  no darwin release, and its lease side refuses by design, so
  `capabilities.lease.supported` is false there.
- **cgroup delegation is required.** The lease puts each browser in a
  cgroup with the budget's memory and CPU limits, so webprobe must run
  inside a cgroup with `cpu` and `memory` delegated, for example
  `systemd-run --user --scope webprobe …`. Without it a run is refused
  `cgroup-delegation-missing`, whose message carries that remedy.
  `capabilities` then reports `lease.supported: false` with the cause
  under `lease.cause` and that remedy under `lease.remedy`, and a host
  must not advertise `browser`.
- **The budget is a share of the host.** Everything webprobe spawns
  stays within 20% of RAM and 40% of CPU, so a host with fewer than 4
  cores cannot fit a full browser's 1.25-core reservation by default
  (`request-will-not-fit`). A single-tenant host such as a CI runner
  raises the shares with `WEBPROBE_BUDGET_CPU_PERCENT` and
  `WEBPROBE_BUDGET_MEMORY_PERCENT` (`queueing_and_leases.md`).
  The host probe also reads `/proc/pressure/memory`; a kernel without
  it is unsupported for the same reason. cgroup v1 hosts work.
- **Release archives are glibc, x86_64 and aarch64 only**
  (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`). No musl
  archive exists and the pinned browsers are glibc builds, so a musl
  or darwin sandbox cannot host webprobe, whatever `platform` it
  reports.
- **Browsers are not in the archive.** A class is available once
  relmap serves its build or `webprobe browsers install` has recorded
  it; `webprobe warm` does either ahead of time. The pins are about
  77 MB (lightpanda) and 201 MB (chrome for testing) on x86_64 linux.
- **Advertising to a user.** `browser class=light` needs
  `lease.supported` and `classes.light.available`; `class=full` needs
  `lease.supported` and `classes.full.available`. A class that is
  `installable` is not yet available: `warm` it first, or accept the
  first-run download. firefox and webkit are separate engines
  (`--engine`), reported under `classes.full.other_engines` and as
  `current:*` checks in `doctor`, and are not offered by default.

### Cold start

A first run on a cold host pays, in order: the download of the build
(into relmap's store, or the install root), lease admission (the
queue), and the launch. Medians of 30 to 40 runs of a release build
(linux x86_64, this repository's own host, relmap on `PATH`, no
browser installed):

| Step | p50 |
| ---- | --- |
| `webprobe vet` of the `minimal` fixture | 35 ms |
| `webprobe capabilities`, no relmap on `PATH` | 2 ms |
| `webprobe capabilities`, relmap on `PATH` (one `--no-install` question) | 52 ms |
| `webprobe warm`, build cached | not measured in this environment (no browser is installed or served here) |
| a light run | not measured in this environment |
| a full run | not measured in this environment |
| first download | not measured; bounded by the sizes above and the host's link |

## Host-local registration

On hosts that keep a central build cache for registered checkouts
(the flexbin tool), a checkout registers once and the binary is built
into the cache, tracking the tree:

```sh
flexbin --repo <checkout-root> scan    # once, after checkout-layout changes
flexbin build webprobe                 # always compiles into the cache
flexbin resolve webprobe               # print the cached binary's path
```

This is the primary channel on such hosts; it needs no release at all.

## Overriding the browser binary

webprobe deliberately has no configuration file. The browser binary
override has exactly two sanctioned spellings: the `--browser-path`
flag and the `WEBPROBE_BROWSER_PATH` environment variable. There is no
`browser.path` config-file surface, and adding one is a recorded
deliberate drop, not a gap.

## macOS status

No darwin artifact has been produced or verified: no macOS build host
has built one. Until one does, darwin releases do not exist, and the
lease side keeps its fail-closed darwin refusals (the memory guard
has no darwin source implemented). Closing this needs the repository
owner to provide a macOS host; it is not closable from a Linux host.

## The shared queue directory (administrator recipe)

The host-wide queue and budget ledger prefer `/run/webprobe` — tmpfs,
cleared at boot, matching the ledger's minutes-scale lifetime. Any
user can use it once an administrator creates it world-writable with
the sticky bit, via a tmpfiles.d drop-in
(`/etc/tmpfiles.d/webprobe.conf`):

```text
d /run/webprobe 1777 root root -
```

Without it, webprobe falls back to `/tmp/webprobe` with the same
mode; on macOS the ledger always lives under `/tmp/webprobe`. Nothing
else is required for single-user hosts.

For cross-user kernel enforcement on Linux, an administrator may
additionally pre-create a delegated slice for all webprobe browsers
(`/etc/systemd/system/webprobe.slice`):

```ini
[Unit]
Description=webprobe browser slice

[Slice]
CPUAccounting=yes
MemoryAccounting=yes
Delegate=yes
```

then `systemctl start webprobe.slice`. Without it, enforcement is
per-user while admission stays host-wide — a split `webprobe doctor`
reports. See `queueing_and_leases.md` for what the ledger is.
