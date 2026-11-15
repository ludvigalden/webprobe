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
build cache below, and archives the owner cuts from a tagged release
are the whole distribution surface.

## Building from source

```sh
cargo build --release -p webprobe
install -m 0755 target/release/webprobe "${HOME}/.local/bin/webprobe"
```

The version the binary answers is the repository's own version:
`webprobe --version` prints the version relmap reports for the
webprobe component when the build could ask a relmap, else the Cargo
version.

## Releases and channels

Releases are declared, not built by tooling in this repository. The
`map/` declaration names the release lines — `webprobe` for the
shipped binary and the crates it is built from, `es` for the
TypeScript packages consumers install from this repository's git tags
(`reference/js_packages.md`) — their channels, stable and beta, and
the tag each release cuts (`v<version>` and `es-v<version>`). The
`changelog/` records hold what each release contains, and `relmap
decide` says whether a line needs one.

The repository keeps no packaging task: when an archive is cut, the
owner builds it by hand from the tagged commit. No Homebrew tap
exists; until the owner creates one, installation is from source.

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
