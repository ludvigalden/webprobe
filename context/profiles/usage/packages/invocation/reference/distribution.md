---
description: >-
  How the webprobe binary is distributed: release archives and checksums,
  the stable and beta channels, the Homebrew tap, host-local
  registration, and the administrator recipe for the shared queue
  directory. No crates.io publishing.
binds_to_depth: main...
---

# Distribution

webprobe ships as a single static binary per platform. There is no
crates.io publishing, by decision: the binary archives and the
Homebrew tap below are the whole distribution surface.

## Release archives

A release is one archive per target triple:

```text
webprobe-<version>-<target>.tar.gz
webprobe-<version>-<target>.tar.gz.sha256
```

The archive holds exactly one entry — the `webprobe` binary, mode
0755, owned by uid/gid 0, with the release commit's timestamp as its
modification time — so the same commit always packs to the same bytes
and the same checksum. The `.sha256` sidecar carries the digest in
`sha256sum -c` form:

```sh
sha256sum -c webprobe-0.1.0-aarch64-unknown-linux-gnu.tar.gz.sha256
tar -xzf webprobe-0.1.0-aarch64-unknown-linux-gnu.tar.gz
install -m 0755 webprobe "${HOME}/.local/bin/webprobe"
```

The version is always the workspace's own version: the packaging task
refuses to ship a binary whose `--version` answers anything else.

## Building a release

From a checkout, the repository's maintenance task builds and packages
the release for the host triple:

```sh
cargo run -p xtask -- release            # build, verify, package
cargo run -p xtask -- release --check    # validate the surface offline
cargo run -p xtask -- release --target aarch64-apple-darwin
```

`--check` validates the version shape, the host triple and the formula
templates without building. `--target` names any rustc target triple
for the archive and the build; a host without that target's toolchain
fails the build loudly — the task never degrades or skips a leg.

The task stops at packaging. Tagging the commit, creating the GitHub
release, pushing, and updating the tap are operator actions, performed
deliberately by hand.

## Channels and the Homebrew tap

There are two channels:

- **stable** — plain `MAJOR.MINOR.PATCH`, published from `main`;
- **beta** — `MAJOR.MINOR.PATCH-beta.N`, published from `beta`.

A release touches exactly one channel and one Homebrew formula: stable
updates `webprobe`, beta updates `webprobe-beta`, so a beta release can
never overwrite the stable formula. The formula templates live in the
repository at `tools/xtask/formulae/`; the packaging task renders the
channel's formula with the version, the archive URL and the checksum
beside the archive it just built.

The tap repository `ludvigalden/homebrew-webprobe` is created by the
owner at the first tagged release; until then Homebrew is not an
installation path. Once it exists:

```sh
brew tap ludvigalden/webprobe
brew install webprobe        # or webprobe-beta
```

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

The darwin build legs are established (`--target aarch64-apple-darwin`
and `--target x86_64-apple-darwin` route through the packaging task),
but no darwin artifact has been produced or verified: no macOS build
host has run them. Until one does, darwin releases do not exist, and
the lease side keeps its fail-closed darwin refusals (the memory guard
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
