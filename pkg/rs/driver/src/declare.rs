//! A resolved browser's identity and the declaration it may speak
//! for. The declarations themselves are the plan crate's data.

use webprobe_lease::Class;
use webprobe_plan::Declaration;
use webprobe_plan::declare::{CONSERVATIVE_FULL, CONSERVATIVE_LIGHT, verified};

/// The declaration a verified version was recorded against.
fn recorded(version: &str) -> Option<Declaration> {
    verified(version).map(|row| row.declaration)
}

/// What a resolved binary's identity resolved to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The version the identity named: the managed install's recorded
    /// version, or the `--version` token an override printed.
    pub version: String,
    /// Whether that version is one the declarations were recorded
    /// against.
    pub verified: bool,
}

impl Identity {
    /// The identity of a version the resolution named or an override's
    /// `--version` line carried. Unknown spellings are unverified,
    /// never refused: the run proceeds on the conservative set.
    pub fn of(_class: Class, version: &str) -> Self {
        Self {
            version: version.to_owned(),
            verified: recorded(version).is_some(),
        }
    }

    /// The identity an override's version line names: the first
    /// whitespace token the verification table knows, else the whole
    /// line, unverified. The line a nightly prints is the only channel
    /// that names its revision.
    pub fn from_line(_class: Class, line: &str) -> Self {
        match line
            .split_whitespace()
            .find(|token| recorded(token).is_some())
        {
            Some(token) => Self::of(_class, token),
            None => Self {
                version: line.to_owned(),
                verified: false,
            },
        }
    }

    /// The declaration this identity is allowed to speak for: the one
    /// recorded against its version when it is verified, else the
    /// resolved class's conservative set.
    pub fn declaration(&self, class: Class) -> Declaration {
        recorded(&self.version).unwrap_or(match class {
            Class::Light => CONSERVATIVE_LIGHT,
            _ => CONSERVATIVE_FULL,
        })
    }

    /// The declaration's name, as the launch record prints it: the
    /// binary's own declaration when verified, the class's conservative
    /// set otherwise.
    pub fn declaration_name(&self, class: Class) -> &'static str {
        if !self.verified {
            return match class {
                Class::Light => "conservative-light",
                _ => "conservative-full",
            };
        }
        // The name follows the recorded version, never the value: two
        // engines can carry byte-identical declarations, and only the
        // version they were recorded against tells them apart.
        name_of(&self.version).unwrap_or("full")
    }
}

/// The name a verified version's declaration prints as.
fn name_of(version: &str) -> Option<&'static str> {
    verified(version).map(|row| row.name)
}
