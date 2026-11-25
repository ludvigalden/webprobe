//! Where each pinned build keeps its binary once unpacked, and the name
//! a carried library gives it: pure data over the manifest's spellings,
//! read by the install and by `build.rs`, which generates the carried
//! library from the manifest, so the two never disagree on a path.

/// Chrome for Testing's name for a platform, from the manifest's `os`
/// and `arch` spellings.
pub(crate) fn cft_platform(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "arm64") => Some("linux-arm64"),
        ("linux", "x64") => Some("linux64"),
        ("macos", "arm64") => Some("mac-arm64"),
        ("macos", "x64") => Some("mac-x64"),
        _ => None,
    }
}

/// The binary's path inside the unpacked tree of a `kind` build for
/// `os`/`arch`; a lightpanda download is the binary itself, named
/// `lightpanda` at the top of the tree.
pub(crate) fn binary(kind: &str, os: &str, arch: &str) -> Option<String> {
    Some(match kind {
        // Both platforms ship one binary at the top of the tree, with
        // no app bundle around it.
        "headless-shell" => {
            let platform = cft_platform(os, arch)?;
            format!("chrome-headless-shell-{platform}/chrome-headless-shell")
        }
        "chromium" => {
            let platform = cft_platform(os, arch)?;
            match os {
                "linux" => format!("chrome-{platform}/chrome"),
                "macos" => format!(
                    "chrome-{platform}/Google Chrome for Testing.app/Contents/MacOS/Google Chrome \
                     for Testing"
                ),
                _ => return None,
            }
        }
        "lightpanda" => "lightpanda".to_owned(),
        // The zip's top directory is `firefox/` on every platform; the
        // mac build wraps the binary in Nightly.app.
        "firefox" => match os {
            "linux" => "firefox/firefox".to_owned(),
            "macos" => "firefox/Nightly.app/Contents/MacOS/firefox".to_owned(),
            _ => return None,
        },
        // The zip has no top directory: the launcher script sits at its
        // root and dispatches to the bundled MiniBrowser.
        "webkit" => "pw_run.sh".to_owned(),
        _ => return None,
    })
}

/// The name relmap serves a `kind` build's binary by: the binary's file
/// name, which relmap requires of an executable's name. `None` where
/// that name is no name relmap takes (the macOS app bundle's spaces):
/// the carried library then leaves the pin out, and that build is never
/// asked of relmap.
pub(crate) fn served_bin(kind: &str, os: &str, arch: &str) -> Option<String> {
    let binary = binary(kind, os, arch)?;
    let name = binary.rsplit('/').next()?.to_owned();
    let mut chars = name.chars();
    let first = chars.next()?;
    let named = first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
    named.then_some(name)
}

/// The carried library's profile: its tools are `webprobe-browsers.T`.
pub(crate) const LIBRARY_PROFILE: &str = "webprobe-browsers";

/// The carried library's tool for a manifest kind.
pub(crate) fn tool(kind: &str) -> Option<&'static str> {
    match kind {
        "chromium" => Some("chrome"),
        "headless-shell" => Some("headless-shell"),
        "lightpanda" => Some("lightpanda"),
        "firefox" => Some("firefox"),
        "webkit" => Some("webkit"),
        _ => None,
    }
}
