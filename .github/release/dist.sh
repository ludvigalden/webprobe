#!/bin/sh
# The release-build of relmap's reusable workflow: writes into
# RELEASE_DIR the webprobe archive of this runner's platform, built from
# the checked-out release commit. The archive holds `webprobe` at its
# top level and nothing else, and is kept only when the binary unpacked
# from it answers `webprobe --version` with the release's version.
#
# Inputs (environment, set by the workflow's build job): RELEASE_DIR,
# RELEASE_VERSION and RELEASE_FILES (the release's file names, one a
# line). cargo, tar and relmap on PATH; relmap gives the binary the
# version it presents (tools/webprobe/build.rs).
set -eu

dir="${RELEASE_DIR:?RELEASE_DIR names no directory}"
version="${RELEASE_VERSION:?RELEASE_VERSION names no version}"
files="${RELEASE_FILES:?RELEASE_FILES names no file}"

fail() {
  echo "dist: $*" >&2
  exit 1
}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-gnu ;;
  *) fail "webprobe declares no platform built on $(uname -s) $(uname -m)" ;;
esac
archive="webprobe-$version-$target.tar.gz"
printf '%s\n' "$files" | grep -qxF "$archive" ||
  fail "the release names no $archive for this runner's platform"

cargo build --release --locked -p webprobe --target "$target"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -C "${CARGO_TARGET_DIR:-target}/$target/release" -czf "$work/$archive" webprobe
mkdir "$work/smoke"
tar -C "$work/smoke" -xzf "$work/$archive"
said="$("$work/smoke/webprobe" --version)"
[ "$said" = "webprobe $version" ] ||
  fail "$archive holds a webprobe that says: $said"

mkdir -p "$dir"
mv "$work/$archive" "$dir/$archive"
echo "dist: wrote $archive"
