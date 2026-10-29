//! Fixture artifacts from committed specs. Zips are written by hand, so
//! a hostile entry is exactly what the spec says, whatever zip library
//! the product reads with.

use std::fs;
use std::path::Path;

/// One archive member.
enum Member {
    Dir(String),
    File {
        name: String,
        mode: u32,
        data: Vec<u8>,
    },
    Link {
        name: String,
        target: String,
    },
}

/// Build the artifact a spec file describes. `raw` specs yield the bare
/// bytes of their one member; every other spec yields a zip archive.
/// `vars` replace their `@NAME@` placeholders in names, targets and data.
pub(crate) fn build(spec: &Path, vars: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(spec).map_err(|e| format!("{}: {e}", spec.display()))?;
    let mut members = Vec::new();
    let mut raw = None;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = || format!("{}:{}", spec.display(), number + 1);
        let mut words = line.splitn(4, ' ');
        let word = |w: Option<&str>| {
            w.map(str::to_owned)
                .ok_or_else(|| format!("{}: short line", at()))
        };
        match words.next() {
            Some("dir") => members.push(Member::Dir(unescape(&word(words.next())?, vars))),
            Some("file") => {
                let name = unescape(&word(words.next())?, vars);
                let mode = u32::from_str_radix(&word(words.next())?, 8)
                    .map_err(|e| format!("{}: mode: {e}", at()))?;
                let data = unescape(&word(words.next())?, vars).into_bytes();
                members.push(Member::File { name, mode, data });
            }
            Some("link") => {
                let name = unescape(&word(words.next())?, vars);
                let target = unescape(&word(words.next())?, vars);
                members.push(Member::Link { name, target });
            }
            Some("raw") => {
                let rest = line.strip_prefix("raw ").unwrap_or_default();
                raw = Some(unescape(rest, vars).into_bytes());
            }
            other => return Err(format!("{}: unknown member kind {other:?}", at())),
        }
    }
    match (raw, members.is_empty()) {
        (Some(bytes), true) => Ok(bytes),
        (None, false) => Ok(zip(&members)),
        _ => Err(format!(
            "{}: a spec is either one raw member or zip members",
            spec.display()
        )),
    }
}

/// `\n`, `\t` and `\\` escapes, then the `@NAME@` placeholders.
fn unescape(text: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    for (name, value) in vars {
        out = out.replace(&format!("@{name}@"), value);
    }
    out
}

const MADE_BY_UNIX: u16 = (3 << 8) | 20;
const NEEDED: u16 = 20;
/// 1980-01-01, the zip epoch: a fixed date keeps archives byte-stable.
const DOS_DATE: u16 = 0x21;

fn zip(members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for member in members {
        let (name, data, external): (&str, &[u8], u32) = match member {
            Member::Dir(name) => (name, &[], ((0o040_755u32) << 16) | 0x10),
            Member::File { name, mode, data } => (name, data, (0o100_000 | mode) << 16),
            Member::Link { name, target } => (name, target.as_bytes(), 0o120_777 << 16),
        };
        let crc = crc32(data);
        let offset = out.len() as u32;
        put32(&mut out, 0x0403_4b50);
        put16(&mut out, NEEDED);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put16(&mut out, DOS_DATE);
        put32(&mut out, crc);
        put32(&mut out, data.len() as u32);
        put32(&mut out, data.len() as u32);
        put16(&mut out, name.len() as u16);
        put16(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        put32(&mut central, 0x0201_4b50);
        put16(&mut central, MADE_BY_UNIX);
        put16(&mut central, NEEDED);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, DOS_DATE);
        put32(&mut central, crc);
        put32(&mut central, data.len() as u32);
        put32(&mut central, data.len() as u32);
        put16(&mut central, name.len() as u16);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put32(&mut central, external);
        put32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    let size = central.len() as u32;
    out.extend_from_slice(&central);
    put32(&mut out, 0x0605_4b50);
    put16(&mut out, 0);
    put16(&mut out, 0);
    put16(&mut out, members.len() as u16);
    put16(&mut out, members.len() as u16);
    put32(&mut out, size);
    put32(&mut out, start);
    put16(&mut out, 0);
    out
}

fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// CRC-32 (IEEE 802.3, reflected), bitwise.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
