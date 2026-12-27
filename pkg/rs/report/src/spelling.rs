//! Finding a value however a page or a server spells it. Each character
//! may stand as itself or behind any of the usual escapes (an address's,
//! a form's, HTML's, JSON's, a quoted string's), whatever its neighbours
//! do: which ones an encoder escapes is its own choice, so a list of
//! whole spellings is never complete. An editor also sets a character as
//! another that reads the same (a blank that does not break, a curved
//! quote, a capital), and puts elements of its own between them.

use std::cell::OnceCell;
use std::collections::BTreeMap;

/// The letters of `value` to look for. A line break is one letter,
/// since a form sends as CR LF what a page or a file holds as LF, and
/// one at the end is not needed: whatever trims a text takes it off.
pub(crate) fn letters(value: &str) -> Vec<char> {
    /// What is left must still be long enough to be no chance match.
    const FLOOR: usize = 4;
    let lines = value.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = lines.trim_end_matches('\n');
    if trimmed.len() < FLOOR {
        return lines.chars().collect();
    }
    trimmed.chars().collect()
}

/// Every stretch of `text` that spells `value`; they may overlap.
pub(crate) fn ranges(text: &Text<'_>, value: &[char]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    follow(text, value, &mut |start, end| {
        found.push((start, end));
        true
    });
    found
}

/// Whether `text` spells `value` anywhere.
pub(crate) fn occurs(text: &Text<'_>, value: &[char]) -> bool {
    let mut found = false;
    follow(text, value, &mut |_, _| {
        found = true;
        false
    });
    found
}

/// The characters a browser or an editor sets in place of one typed, and
/// the one typed: blanks at an end or in a row, curved quotes, long dashes,
/// three dots in one.
const ALIKE: &[(char, &[char])] = &[
    (' ', &['\u{a0}', '\u{2009}', '\u{202f}']),
    ('\'', &['\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}']),
    ('"', &['\u{201c}', '\u{201d}', '\u{201e}', '\u{201f}']),
    (
        '-',
        &[
            '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
        ],
    ),
    ('.', &['\u{2026}']),
];

/// The characters no one sees, which an editor puts between two others.
const UNSEEN: &[char] = &[
    '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
];

/// The characters that read as `letter` does, itself left out: those of
/// [`ALIKE`], and the letter in the other case.
fn alike(letter: char) -> impl Iterator<Item = char> {
    fn one(mut cased: impl Iterator<Item = char>) -> Option<char> {
        cased.next().filter(|_| cased.next().is_none())
    }
    let cased = [one(letter.to_lowercase()), one(letter.to_uppercase())];
    ALIKE
        .iter()
        .filter(move |(typed, set)| *typed == letter || set.contains(&letter))
        .flat_map(|(typed, set)| std::iter::once(*typed).chain(set.iter().copied()))
        .chain(cased.into_iter().flatten())
        .filter(move |other| *other != letter)
}

/// A text to look in, with its tags once one is asked for: many values are
/// looked for in one text.
pub(crate) struct Text<'a> {
    text: &'a str,
    tags: OnceCell<Vec<Tag>>,
}

/// Where a tag or a comment ends, and what it is.
#[derive(Clone, Copy)]
struct Tag {
    at: usize,
    end: usize,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// It marks a part of a line, as an editor does: `span`, `b`.
    Inline,
    /// It begins or ends a line: `p`, `br`.
    Line,
    Other,
}

impl<'a> Text<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            tags: OnceCell::new(),
        }
    }

    fn tag(&self, at: usize) -> Option<Tag> {
        let tags = self.tags.get_or_init(|| tags(self.text.as_bytes()));
        // The last of the text stands first.
        let found = tags.binary_search_by(|tag| at.cmp(&tag.at)).ok()?;
        Some(tags[found])
    }
}

/// Every tag and comment, the last first. Read once from the end, so a
/// text of tags never closed costs no more than another.
fn tags(text: &[u8]) -> Vec<Tag> {
    let mut found = Vec::new();
    // Where what is read from here on ends, outside quotes and inside each.
    let (mut bare, mut double, mut single) = (None, None, None);
    let mut comment = None;
    for at in (0..text.len()).rev() {
        let rest = &text[at..];
        match rest[0] {
            b'>' => bare = Some(at + 1),
            b'"' => std::mem::swap(&mut bare, &mut double),
            b'\'' => std::mem::swap(&mut bare, &mut single),
            b'-' if rest.starts_with(b"-->") => comment = Some(at + 3),
            b'<' => {
                if rest.starts_with(b"<!--") {
                    if let Some(end) = comment {
                        let kind = Kind::Inline;
                        found.push(Tag { at, end, kind });
                    }
                    continue;
                }
                let name = rest[1..].strip_prefix(b"/").unwrap_or(&rest[1..]);
                if let Some(end) = bare
                    && name.first().is_some_and(u8::is_ascii_alphabetic)
                {
                    let kind = kind(name);
                    found.push(Tag { at, end, kind });
                }
            }
            _ => {}
        }
    }
    found
}

/// The bytes a spelling of `letter` starts with.
fn starts(letter: char) -> [bool; 256] {
    let mut starts = [false; 256];
    for letter in std::iter::once(letter).chain(alike(letter)) {
        starts[usize::from(letter.encode_utf8(&mut [0; 4]).as_bytes()[0])] = true;
    }
    for sign in b"%\\&" {
        starts[usize::from(*sign)] = true;
    }
    starts[usize::from(b'+')] |= letter == ' ';
    starts[usize::from(b'\r')] |= letter == '\n';
    if letter.is_whitespace() {
        // The first bytes of every blank there is.
        for byte in b"\t\n\x0b\x0c\r \xc2\xe1\xe2\xe3" {
            starts[usize::from(*byte)] = true;
        }
    }
    starts
}

/// The length of the blank `text` starts with.
fn blank(text: &str) -> Option<usize> {
    let first = text.chars().next().filter(|first| first.is_whitespace())?;
    Some(first.len_utf8())
}

fn kind(name: &[u8]) -> Kind {
    const INLINE: &[&str] = &[
        "b", "code", "del", "em", "font", "i", "ins", "mark", "s", "small", "span", "strong",
        "sub", "sup", "u", "wbr",
    ];
    const LINE: &[&str] = &["blockquote", "br", "div", "li", "ol", "p", "pre", "ul"];
    let length = name
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric())
        .count();
    let one_of = |known: &[&str]| {
        known
            .iter()
            .any(|known| name[..length].eq_ignore_ascii_case(known.as_bytes()))
    };
    if one_of(INLINE) {
        Kind::Inline
    } else if one_of(LINE) {
        Kind::Line
    } else {
        Kind::Other
    }
}

/// How many letters a value must have to be found with any tag at all
/// inside it. A shorter one is met by chance: `20` and `24` in two cells.
const LONG: usize = 8;

/// Read `text` once, following every spelling begun: how many letters
/// are read by a place, and where the first of them began. Each such
/// state is met once, however many ways lead to it. `told` says whether
/// to read on.
fn follow(text: &Text<'_>, value: &[char], told: &mut dyn FnMut(usize, usize) -> bool) {
    let Some(first) = value.first() else {
        return;
    };
    let begins = starts(*first);
    // Most places that start as the value does go no further, and say so.
    let seconds = value
        .get(1)
        .filter(|_| first.is_ascii_alphanumeric())
        .map(|second| {
            let mut starts = starts(*second);
            starts[usize::from(b'<')] = true;
            for unseen in UNSEEN {
                starts[usize::from(unseen.encode_utf8(&mut [0; 4]).as_bytes()[0])] = true;
            }
            starts
        });
    let long = value.len() >= LONG;
    let bytes = text.text.as_bytes();
    let mut begun: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut at = 0;
    loop {
        if begun.is_empty() {
            match bytes[at..]
                .iter()
                .position(|byte| begins[usize::from(*byte)])
            {
                Some(skipped) => at += skipped,
                None => return,
            }
        }
        if let Some(byte) = bytes.get(at)
            && begins[usize::from(*byte)]
            && seconds.as_ref().is_none_or(|seconds| {
                matches!(byte, b'%' | b'\\' | b'&')
                    || bytes
                        .get(at + 1)
                        .is_some_and(|next| seconds[usize::from(*next)])
            })
        {
            begun.insert((at, 0), at);
        }
        while let Some(state) = begun.first_entry() {
            let (place, read) = *state.key();
            if place > at {
                break;
            }
            let start = state.remove();
            let Some(letter) = value.get(read) else {
                if !told(start, at) {
                    return;
                }
                continue;
            };
            let mut go = |place: usize, read: usize| {
                begun
                    .entry((place, read))
                    .and_modify(|known| *known = start.min(*known))
                    .or_insert(start);
            };
            spelled(&bytes[at..], *letter, &mut |length| {
                go(at + length, read + 1);
            });
            if read == 0 {
                continue;
            }
            // A run of these is often set as one.
            let before = value[read - 1];
            if *letter == before && matches!(letter, '-' | '.' | ' ')
                || long && letter.is_whitespace() && before.is_whitespace()
            {
                go(at, read + 1);
            }
            // Whatever blanks stand for a blank, however many.
            if long && let Some(blank) = text.text.get(at..).and_then(blank) {
                if letter.is_whitespace() {
                    go(at + blank, read + 1);
                }
                if before.is_whitespace() {
                    go(at + blank, read);
                }
            }
            if let Some(unseen) = UNSEEN
                .iter()
                .map(|unseen| (unseen, unseen.len_utf8()))
                .find(|(unseen, length)| {
                    bytes.get(at..at + length) == Some(unseen.encode_utf8(&mut [0; 4]).as_bytes())
                })
            {
                go(at + unseen.1, read);
            }
            if bytes.get(at) == Some(&b'<')
                && let Some(tag) = text.tag(at)
            {
                let line = tag.kind == Kind::Line;
                if long || tag.kind == Kind::Inline || (line && before == '\n') {
                    go(tag.end, read);
                }
                // The line an element is, or the blank between two.
                if *letter == '\n' && (long || line) || long && *letter == ' ' {
                    go(tag.end, read + 1);
                }
                // What stands between two elements of a source set in lines.
                let blank = bytes[tag.end..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_whitespace())
                    .count();
                if long && blank > 0 {
                    go(tag.end + blank, read);
                }
            }
        }
        at += 1;
        if at > bytes.len() {
            return;
        }
    }
}

/// Whether `text` is one spelling of `value` and nothing else.
pub(crate) fn whole(text: &str, value: &[char]) -> bool {
    !value.is_empty() && end_of(text, 0, value) == Some(text.len())
}

/// Where the longest spelling of `value` that starts at `at` ends. A
/// character can have several readings there (a backslash as itself, or
/// as half of an escaped one), so every one is followed.
fn end_of(text: &str, at: usize, value: &[char]) -> Option<usize> {
    let mut ends = vec![at];
    let mut next = Vec::new();
    for letter in value {
        for end in ends.drain(..) {
            spelled(&text.as_bytes()[end..], *letter, &mut |length| {
                next.push(end + length);
            });
        }
        next.sort_unstable();
        next.dedup();
        std::mem::swap(&mut ends, &mut next);
        if ends.is_empty() {
            return None;
        }
    }
    ends.last().copied()
}

/// Tell `ends` the length of each spelling of `letter` that `text`
/// starts with; a line break is LF, CR or both.
fn spelled(text: &[u8], letter: char, ends: &mut dyn FnMut(usize)) {
    spelled_alone(text, letter, ends);
    for other in alike(letter) {
        spelled_alone(text, other, ends);
    }
    if letter == '\n' {
        spelled_alone(text, '\r', &mut |length| {
            ends(length);
            spelled_alone(&text[length..], '\n', &mut |rest| ends(length + rest));
        });
    }
}

fn spelled_alone(text: &[u8], letter: char, ends: &mut dyn FnMut(usize)) {
    let mut buffer = [0; 4];
    let bytes = letter.encode_utf8(&mut buffer).as_bytes();
    if text.starts_with(bytes) {
        ends(bytes.len());
    }
    let mut units = [0; 2];
    let units = letter.encode_utf16(&mut units);
    // One byte of the old western encoding, as `escape()` writes it.
    let single = u8::try_from(u32::from(letter)).ok();
    let mut escaped = |prefix: &[u8]| {
        if let Some(length) = octets(text, prefix, bytes) {
            ends(length);
        }
        if let Some(byte) = single
            && let Some(length) = octets(text, prefix, &[byte])
        {
            ends(length);
        }
    };
    match text.first() {
        Some(b'%') => {
            escaped(b"%");
            if let Some(length) = quads(text, b"%u", units) {
                ends(length);
            }
        }
        Some(b'+') if letter == ' ' => ends(1),
        Some(b'\\') => {
            escaped(b"\\x");
            if let Some(length) = quads(text, b"\\u", units) {
                ends(length);
            }
            if let Some(length) = braced(text, letter) {
                ends(length);
            }
            let short = match text.get(1) {
                Some(b'n') => Some('\n'),
                Some(b'r') => Some('\r'),
                Some(b't') => Some('\t'),
                Some(b'b') => Some('\u{8}'),
                Some(b'f') => Some('\u{c}'),
                Some(b'v') => Some('\u{b}'),
                Some(b'0') => Some('\0'),
                Some(byte) if byte.is_ascii_punctuation() => Some(char::from(*byte)),
                _ => None,
            };
            if short == Some(letter) {
                ends(2);
            }
        }
        Some(b'&') => {
            if let Some(length) = entity(text, letter) {
                ends(length);
            }
        }
        _ => {}
    }
}

/// `bytes`, each as `prefix` and two hex digits.
fn octets(text: &[u8], prefix: &[u8], bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    for byte in bytes {
        at += hex(&text[at..], prefix, 2, u32::from(*byte))?;
    }
    Some(at)
}

/// UTF-16 `units`, each as `prefix` and four hex digits.
fn quads(text: &[u8], prefix: &[u8], units: &[u16]) -> Option<usize> {
    let mut at = 0;
    for unit in units {
        at += hex(&text[at..], prefix, 4, u32::from(*unit))?;
    }
    Some(at)
}

fn hex(text: &[u8], prefix: &[u8], digits: usize, wanted: u32) -> Option<usize> {
    let end = prefix.len() + digits;
    let written = text
        .strip_prefix(prefix)?
        .get(..digits)
        .and_then(|written| number(written, 16))?;
    (written == wanted).then_some(end)
}

/// `\u{f6}`.
fn braced(text: &[u8], letter: char) -> Option<usize> {
    let inner = text.strip_prefix(b"\\u{")?;
    let close = inner.iter().take(16).position(|byte| *byte == b'}')?;
    (number(&inner[..close], 16)? == u32::from(letter)).then_some(close + 4)
}

/// `&#246;`, `&#xF6;`, either without its semicolon, or `&ouml;`.
fn entity(text: &[u8], letter: char) -> Option<usize> {
    let inner = &text[1..];
    let Some(digits) = inner.strip_prefix(b"#") else {
        let known = NAMED.partition_point(|(named, _)| *named < letter);
        return NAMED[known..]
            .iter()
            .take_while(|(named, _)| *named == letter)
            .find(|(_, name)| {
                inner
                    .strip_prefix(name.as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&b';'))
            })
            .map(|(_, name)| name.len() + 2);
    };
    let (digits, radix, start) = match digits.first() {
        Some(b'x' | b'X') => (&digits[1..], 16, 3),
        _ => (digits, 10, 2),
    };
    let count = digits
        .iter()
        .take_while(|byte| char::from(**byte).is_digit(radix))
        .count();
    if number(&digits[..count], radix)? != u32::from(letter) {
        return None;
    }
    let closed = digits.get(count) == Some(&b';');
    Some(start + count + usize::from(closed))
}

/// Digits as a number; none for no digits, another byte or one past any
/// character.
fn number(digits: &[u8], radix: u32) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |number, byte| {
        let digit = char::from(*byte).to_digit(radix)?;
        number.checked_mul(radix)?.checked_add(digit)
    })
}

/// HTML's names for the signs of ASCII and the letters of the western
/// and central European alphabets, in the order of their characters.
const NAMED: &[(char, &str)] = &[
    ('\t', "Tab"),
    ('\n', "NewLine"),
    ('!', "excl"),
    ('"', "QUOT"),
    ('"', "quot"),
    ('#', "num"),
    ('$', "dollar"),
    ('%', "percnt"),
    ('&', "AMP"),
    ('&', "amp"),
    ('\'', "apos"),
    ('(', "lpar"),
    (')', "rpar"),
    ('*', "ast"),
    ('*', "midast"),
    ('+', "plus"),
    (',', "comma"),
    ('.', "period"),
    ('/', "sol"),
    (':', "colon"),
    (';', "semi"),
    ('<', "LT"),
    ('<', "lt"),
    ('=', "equals"),
    ('>', "GT"),
    ('>', "gt"),
    ('?', "quest"),
    ('@', "commat"),
    ('[', "lbrack"),
    ('[', "lsqb"),
    ('\\', "bsol"),
    (']', "rbrack"),
    (']', "rsqb"),
    ('^', "Hat"),
    ('_', "UnderBar"),
    ('_', "lowbar"),
    ('`', "DiacriticalGrave"),
    ('`', "grave"),
    ('{', "lbrace"),
    ('{', "lcub"),
    ('|', "VerticalLine"),
    ('|', "verbar"),
    ('|', "vert"),
    ('}', "rbrace"),
    ('}', "rcub"),
    ('\u{a0}', "NonBreakingSpace"),
    ('\u{a0}', "nbsp"),
    ('¡', "iexcl"),
    ('¢', "cent"),
    ('£', "pound"),
    ('¤', "curren"),
    ('¥', "yen"),
    ('¦', "brvbar"),
    ('§', "sect"),
    ('¨', "Dot"),
    ('¨', "DoubleDot"),
    ('¨', "die"),
    ('¨', "uml"),
    ('©', "COPY"),
    ('©', "copy"),
    ('ª', "ordf"),
    ('«', "laquo"),
    ('¬', "not"),
    ('\u{ad}', "shy"),
    ('®', "REG"),
    ('®', "circledR"),
    ('®', "reg"),
    ('¯', "macr"),
    ('¯', "strns"),
    ('°', "deg"),
    ('±', "PlusMinus"),
    ('±', "plusmn"),
    ('±', "pm"),
    ('²', "sup2"),
    ('³', "sup3"),
    ('´', "DiacriticalAcute"),
    ('´', "acute"),
    ('µ', "micro"),
    ('¶', "para"),
    ('·', "CenterDot"),
    ('·', "centerdot"),
    ('·', "middot"),
    ('¸', "Cedilla"),
    ('¸', "cedil"),
    ('¹', "sup1"),
    ('º', "ordm"),
    ('»', "raquo"),
    ('¼', "frac14"),
    ('½', "frac12"),
    ('½', "half"),
    ('¾', "frac34"),
    ('¿', "iquest"),
    ('À', "Agrave"),
    ('Á', "Aacute"),
    ('Â', "Acirc"),
    ('Ã', "Atilde"),
    ('Ä', "Auml"),
    ('Å', "Aring"),
    ('Å', "angst"),
    ('Æ', "AElig"),
    ('Ç', "Ccedil"),
    ('È', "Egrave"),
    ('É', "Eacute"),
    ('Ê', "Ecirc"),
    ('Ë', "Euml"),
    ('Ì', "Igrave"),
    ('Í', "Iacute"),
    ('Î', "Icirc"),
    ('Ï', "Iuml"),
    ('Ð', "ETH"),
    ('Ñ', "Ntilde"),
    ('Ò', "Ograve"),
    ('Ó', "Oacute"),
    ('Ô', "Ocirc"),
    ('Õ', "Otilde"),
    ('Ö', "Ouml"),
    ('×', "times"),
    ('Ø', "Oslash"),
    ('Ù', "Ugrave"),
    ('Ú', "Uacute"),
    ('Û', "Ucirc"),
    ('Ü', "Uuml"),
    ('Ý', "Yacute"),
    ('Þ', "THORN"),
    ('ß', "szlig"),
    ('à', "agrave"),
    ('á', "aacute"),
    ('â', "acirc"),
    ('ã', "atilde"),
    ('ä', "auml"),
    ('å', "aring"),
    ('æ', "aelig"),
    ('ç', "ccedil"),
    ('è', "egrave"),
    ('é', "eacute"),
    ('ê', "ecirc"),
    ('ë', "euml"),
    ('ì', "igrave"),
    ('í', "iacute"),
    ('î', "icirc"),
    ('ï', "iuml"),
    ('ð', "eth"),
    ('ñ', "ntilde"),
    ('ò', "ograve"),
    ('ó', "oacute"),
    ('ô', "ocirc"),
    ('õ', "otilde"),
    ('ö', "ouml"),
    ('÷', "div"),
    ('÷', "divide"),
    ('ø', "oslash"),
    ('ù', "ugrave"),
    ('ú', "uacute"),
    ('û', "ucirc"),
    ('ü', "uuml"),
    ('ý', "yacute"),
    ('þ', "thorn"),
    ('ÿ', "yuml"),
    ('Ā', "Amacr"),
    ('ā', "amacr"),
    ('Ă', "Abreve"),
    ('ă', "abreve"),
    ('Ą', "Aogon"),
    ('ą', "aogon"),
    ('Ć', "Cacute"),
    ('ć', "cacute"),
    ('Ĉ', "Ccirc"),
    ('ĉ', "ccirc"),
    ('Ċ', "Cdot"),
    ('ċ', "cdot"),
    ('Č', "Ccaron"),
    ('č', "ccaron"),
    ('Ď', "Dcaron"),
    ('ď', "dcaron"),
    ('Đ', "Dstrok"),
    ('đ', "dstrok"),
    ('Ē', "Emacr"),
    ('ē', "emacr"),
    ('Ė', "Edot"),
    ('ė', "edot"),
    ('Ę', "Eogon"),
    ('ę', "eogon"),
    ('Ě', "Ecaron"),
    ('ě', "ecaron"),
    ('Ĝ', "Gcirc"),
    ('ĝ', "gcirc"),
    ('Ğ', "Gbreve"),
    ('ğ', "gbreve"),
    ('Ġ', "Gdot"),
    ('ġ', "gdot"),
    ('Ģ', "Gcedil"),
    ('Ĥ', "Hcirc"),
    ('ĥ', "hcirc"),
    ('Ħ', "Hstrok"),
    ('ħ', "hstrok"),
    ('Ĩ', "Itilde"),
    ('ĩ', "itilde"),
    ('Ī', "Imacr"),
    ('ī', "imacr"),
    ('Į', "Iogon"),
    ('į', "iogon"),
    ('İ', "Idot"),
    ('ı', "imath"),
    ('ı', "inodot"),
    ('Ĳ', "IJlig"),
    ('ĳ', "ijlig"),
    ('Ĵ', "Jcirc"),
    ('ĵ', "jcirc"),
    ('Ķ', "Kcedil"),
    ('ķ', "kcedil"),
    ('ĸ', "kgreen"),
    ('Ĺ', "Lacute"),
    ('ĺ', "lacute"),
    ('Ļ', "Lcedil"),
    ('ļ', "lcedil"),
    ('Ľ', "Lcaron"),
    ('ľ', "lcaron"),
    ('Ŀ', "Lmidot"),
    ('ŀ', "lmidot"),
    ('Ł', "Lstrok"),
    ('ł', "lstrok"),
    ('Ń', "Nacute"),
    ('ń', "nacute"),
    ('Ņ', "Ncedil"),
    ('ņ', "ncedil"),
    ('Ň', "Ncaron"),
    ('ň', "ncaron"),
    ('ŉ', "napos"),
    ('Ŋ', "ENG"),
    ('ŋ', "eng"),
    ('Ō', "Omacr"),
    ('ō', "omacr"),
    ('Ő', "Odblac"),
    ('ő', "odblac"),
    ('Œ', "OElig"),
    ('œ', "oelig"),
    ('Ŕ', "Racute"),
    ('ŕ', "racute"),
    ('Ŗ', "Rcedil"),
    ('ŗ', "rcedil"),
    ('Ř', "Rcaron"),
    ('ř', "rcaron"),
    ('Ś', "Sacute"),
    ('ś', "sacute"),
    ('Ŝ', "Scirc"),
    ('ŝ', "scirc"),
    ('Ş', "Scedil"),
    ('ş', "scedil"),
    ('Š', "Scaron"),
    ('š', "scaron"),
    ('Ţ', "Tcedil"),
    ('ţ', "tcedil"),
    ('Ť', "Tcaron"),
    ('ť', "tcaron"),
    ('Ŧ', "Tstrok"),
    ('ŧ', "tstrok"),
    ('Ũ', "Utilde"),
    ('ũ', "utilde"),
    ('Ū', "Umacr"),
    ('ū', "umacr"),
    ('Ŭ', "Ubreve"),
    ('ŭ', "ubreve"),
    ('Ů', "Uring"),
    ('ů', "uring"),
    ('Ű', "Udblac"),
    ('ű', "udblac"),
    ('Ų', "Uogon"),
    ('ų', "uogon"),
    ('Ŵ', "Wcirc"),
    ('ŵ', "wcirc"),
    ('Ŷ', "Ycirc"),
    ('ŷ', "ycirc"),
    ('Ÿ', "Yuml"),
    ('Ź', "Zacute"),
    ('ź', "zacute"),
    ('Ż', "Zdot"),
    ('ż', "zdot"),
    ('Ž', "Zcaron"),
    ('ž', "zcaron"),
    ('\u{2009}', "thinsp"),
    ('\u{2010}', "hyphen"),
    ('\u{2013}', "ndash"),
    ('\u{2014}', "mdash"),
    ('\u{2018}', "lsquo"),
    ('\u{2019}', "rsquo"),
    ('\u{201c}', "ldquo"),
    ('\u{201d}', "rdquo"),
    ('\u{2026}', "hellip"),
    ('€', "euro"),
];
