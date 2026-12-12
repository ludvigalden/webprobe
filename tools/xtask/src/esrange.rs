//! The ES packages' supported binary range against the binary they are
//! released beside: `SUPPORTED_BINARY_RANGE` in
//! `pkg/es/core/src/resolve.ts` must cover `workspace.package.version`
//! in `Cargo.toml`. Both are read as text, so the range cannot drift
//! from the binary unnoticed (webprobe#69: es-v0.3.0 still refused 0.3).

use std::fs;
use std::path::Path;

const RANGE_SOURCE: &str = "pkg/es/core/src/resolve.ts";
const MANIFEST: &str = "Cargo.toml";

/// Run the check and report every violation found.
pub(crate) fn run(root: &Path) -> Result<(), Vec<String>> {
    let read = |rel: &str| {
        fs::read_to_string(root.join(rel))
            .map_err(|error| vec![format!("esrange: cannot read {rel}: {error}")])
    };
    let source = read(RANGE_SOURCE)?;
    let manifest = read(MANIFEST)?;
    let range = range(&source).ok_or_else(|| {
        vec![format!(
            "esrange: {RANGE_SOURCE} has no `SUPPORTED_BINARY_RANGE = \"^MAJOR.MINOR\"`"
        )]
    })?;
    let version = workspace_version(&manifest).ok_or_else(|| {
        vec![format!(
            "esrange: {MANIFEST} has no `version = \"MAJOR.MINOR.PATCH\"` under [workspace.package]"
        )]
    })?;
    if covers(range, version) {
        Ok(())
    } else {
        Err(vec![format!(
            "esrange: SUPPORTED_BINARY_RANGE ^{}.{} in {RANGE_SOURCE} does not cover the binary's version {}.{}.{} in {MANIFEST}",
            range.0, range.1, version.0, version.1, version.2
        )])
    }
}

/// Whether the caret range `^major.minor` admits the version, with the
/// pre-1.0 rule that a caret range is one minor line.
fn covers(range: (u64, u64), version: (u64, u64, u64)) -> bool {
    if range.0 != version.0 {
        return false;
    }
    if range.0 == 0 {
        version.1 == range.1
    } else {
        version.1 >= range.1
    }
}

/// The `^MAJOR.MINOR` of `SUPPORTED_BINARY_RANGE = "..."`.
fn range(source: &str) -> Option<(u64, u64)> {
    let rest = source.split("SUPPORTED_BINARY_RANGE = \"").nth(1)?;
    let value = rest.split('"').next()?.strip_prefix('^')?;
    let (major, minor) = value.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The `version` of the `[workspace.package]` table.
fn workspace_version(manifest: &str) -> Option<(u64, u64, u64)> {
    let table = manifest.split("[workspace.package]").nth(1)?;
    let table = table.split("\n[").next()?;
    let line = table
        .lines()
        .find(|line| line.trim_start().starts_with("version"))?;
    let value = line.split('"').nth(1)?;
    let mut parts = value.split(['.', '-', '+']);
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}
