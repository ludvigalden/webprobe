//! A small Rust scanner: comments and literals are blanked in place so
//! patterns never match prose; spans come from bracket matching.

use std::collections::BTreeSet;

/// One source file, raw and with comments and literals blanked.
pub struct Source {
    /// The file's path, for messages.
    pub name: String,
    /// The original text.
    pub raw: String,
    /// The text with every comment and literal body replaced by spaces.
    pub code: String,
}

impl Source {
    /// Lexes `raw` into a blanked copy.
    pub fn new(name: impl Into<String>, raw: impl Into<String>) -> Self {
        let raw = raw.into();
        let code = blank(&raw);
        Self {
            name: name.into(),
            raw,
            code,
        }
    }

    /// The 1-based line of a byte offset.
    pub fn line(&self, at: usize) -> usize {
        self.raw[..at.min(self.raw.len())].matches('\n').count() + 1
    }
}

/// A located function: its name and the byte span of its body braces.
#[derive(Clone, Debug)]
pub struct Func {
    pub name: String,
    pub body: (usize, usize),
}

fn blank(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let erase = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in out.iter_mut().take(to).skip(from) {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |p| i + p);
                erase(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0usize;
                let mut j = i;
                while j < b.len() {
                    if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                erase(&mut out, i, j);
                i = j;
            }
            b'r' | b'b' if raw_string_start(b, i).is_some() => {
                let (open_end, hashes) = raw_string_start(b, i).unwrap_or((i, 0));
                let mut close = b"\"".to_vec();
                close.extend(std::iter::repeat_n(b'#', hashes));
                let end = find(b, open_end, &close).map_or(b.len(), |p| p + close.len());
                erase(&mut out, open_end, end.saturating_sub(close.len()));
                i = end;
            }
            b'"' => {
                let end = string_end(b, i + 1);
                erase(&mut out, i + 1, end.saturating_sub(1));
                i = end;
            }
            b'\'' => {
                if let Some(end) = char_end(b, i) {
                    erase(&mut out, i + 1, end - 1);
                    i = end;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `r"`, `r#"`, `br"`, `br#"` — returns the offset after the opening
/// quote and the hash count.
fn raw_string_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && ident_byte(b[i - 1]) {
        return None;
    }
    let mut j = i;
    if b[j] == b'b' {
        j += 1;
    }
    if b.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while b.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j + 1, hashes))
}

fn string_end(b: &[u8], mut j: usize) -> usize {
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

/// A char literal's end, or `None` for a lifetime.
fn char_end(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i + 1) == Some(&b'\\') {
        let close = b[i + 2..].iter().position(|&c| c == b'\'')?;
        return Some(i + 2 + close + 1);
    }
    let rest = std::str::from_utf8(&b[i + 1..]).ok()?;
    let c = rest.chars().next()?;
    let after = i + 1 + c.len_utf8();
    (b.get(after) == Some(&b'\'')).then_some(after + 1)
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// The offset just past the bracket matching the one at `open`.
pub fn matching(code: &str, open: usize) -> Option<usize> {
    let b = code.as_bytes();
    let (o, c) = match b.get(open)? {
        b'{' => (b'{', b'}'),
        b'(' => (b'(', b')'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (k, &byte) in b.iter().enumerate().skip(open) {
        if byte == o {
            depth += 1;
        } else if byte == c {
            depth -= 1;
            if depth == 0 {
                return Some(k + 1);
            }
        }
    }
    None
}

/// Every whole-word occurrence of `word` in `code[from..to]`.
pub fn words(code: &str, word: &str, from: usize, to: usize) -> Vec<usize> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut at = from;
    while let Some(p) = code.get(at..to).and_then(|s| s.find(word)) {
        let start = at + p;
        let end = start + word.len();
        let before = start == 0 || !ident_byte(b[start - 1]);
        let after = end >= b.len() || !ident_byte(b[end]);
        if before && after {
            out.push(start);
        }
        at = end;
    }
    out
}

/// Every function in a source, with its body span. A trait method
/// without a body is skipped.
pub fn functions(src: &Source) -> Vec<Func> {
    let code = &src.code;
    let b = code.as_bytes();
    let mut out = Vec::new();
    for at in words(code, "fn", 0, code.len()) {
        let mut j = at + 2;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let start = j;
        while j < b.len() && ident_byte(b[j]) {
            j += 1;
        }
        if start == j {
            continue;
        }
        let name = code[start..j].to_string();
        // The body is the first `{` at paren depth zero; a `;` first
        // means a declaration without a body.
        let mut depth = 0i32;
        let mut k = j;
        let mut body = None;
        while k < b.len() {
            match b[k] {
                b'(' | b'[' | b'<' => depth += 1,
                b')' | b']' => depth -= 1,
                b'>' if k > 0 && b[k - 1] != b'-' && b[k - 1] != b'=' => depth -= 1,
                b'{' if depth <= 0 => {
                    body = matching(code, k).map(|end| (k, end));
                    break;
                }
                b';' if depth <= 0 => break,
                _ => {}
            }
            k += 1;
        }
        if let Some(body) = body {
            out.push(Func { name, body });
        }
    }
    out
}

/// The body spans of every `impl … <ty> … {` block.
pub fn impl_blocks(src: &Source, ty: &str) -> Vec<(usize, usize)> {
    let code = &src.code;
    let mut out = Vec::new();
    for at in words(code, "impl", 0, code.len()) {
        // Only an item-position `impl` opens a block; `impl Trait` in a
        // signature follows `:`, `(`, `,` or `->`.
        let before = code[..at].trim_end();
        let item = before.is_empty() || before.ends_with(['}', ';', '{', ']']);
        if !item {
            continue;
        }
        let Some(open) = code[at..].find('{').map(|p| at + p) else {
            continue;
        };
        let header = &code[at..open];
        if header.contains(';') {
            continue;
        }
        if !words(header, ty, 0, header.len()).is_empty() {
            if let Some(end) = matching(code, open) {
                out.push((open, end));
            }
        }
    }
    out
}

/// The argument spans of every `.<method>(…)` call.
pub fn call_args(src: &Source, method: &str) -> Vec<(usize, usize)> {
    let code = &src.code;
    let b = code.as_bytes();
    let mut out = Vec::new();
    for at in words(code, method, 0, code.len()) {
        if at == 0 || b[at - 1] != b'.' {
            continue;
        }
        let mut j = at + method.len();
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if b.get(j) == Some(&b'(') {
            if let Some(end) = matching(code, j) {
                out.push((j, end));
            }
        }
    }
    out
}

/// Every identifier followed by `(` in a span: free and method calls.
pub fn called(code: &str, from: usize, to: usize) -> BTreeSet<String> {
    let b = code.as_bytes();
    let mut out = BTreeSet::new();
    let mut j = from;
    while j < to {
        if ident_byte(b[j]) && (j == 0 || !ident_byte(b[j - 1])) {
            let start = j;
            while j < to && ident_byte(b[j]) {
                j += 1;
            }
            let mut k = j;
            while k < to && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if b.get(k) == Some(&b'(') {
                out.insert(code[start..j].to_string());
            }
        } else {
            j += 1;
        }
    }
    out
}
