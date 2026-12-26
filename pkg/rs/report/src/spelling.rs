//! Finding a value however a page or a server spells it. Each character
//! may stand as itself or behind any of the usual escapes (an address's,
//! a form's, HTML's, JSON's, a quoted string's), whatever its neighbours
//! do: which ones an encoder escapes is its own choice, so a list of
//! whole spellings is never complete. An editor also sets a character as
//! another that reads the same (a blank that does not break, a curved
//! quote), and puts elements of its own between them.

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
pub(crate) fn ranges(text: &str, value: &[char]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    follow(text, value, &mut |start, end| {
        found.push((start, end));
        true
    });
    found
}

/// Whether `text` spells `value` anywhere.
pub(crate) fn occurs(text: &str, value: &[char]) -> bool {
    let mut found = false;
    follow(text, value, &mut |_, _| {
        found = true;
        false
    });
    found
}

/// The characters a browser or an editor sets in place of one typed, and
/// the one typed: blanks at an end or in a row, curved quotes, long dashes.
const ALIKE: &[(char, &[char])] = &[
    (' ', &['\u{a0}']),
    ('\'', &['\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}']),
    ('"', &['\u{201c}', '\u{201d}', '\u{201e}', '\u{201f}']),
    (
        '-',
        &[
            '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2212}',
        ],
    ),
];

/// The characters that read as `letter` does, itself left out.
fn alike(letter: char) -> impl Iterator<Item = char> {
    ALIKE
        .iter()
        .filter(move |(typed, set)| *typed == letter || set.contains(&letter))
        .flat_map(|(typed, set)| std::iter::once(*typed).chain(set.iter().copied()))
        .filter(move |other| *other != letter)
}

/// The longest tag that is passed over between two characters.
const TAG: usize = 2048;

/// Where the tag that `text` begins with at `at` ends, if one stands there.
fn tag_end(text: &[u8], at: usize) -> Option<usize> {
    let tag = &text[at..text.len().min(at + TAG)];
    if !matches!(tag.get(1), Some(byte) if byte.is_ascii_alphabetic() || matches!(byte, b'/' | b'!'))
    {
        return None;
    }
    let mut quote = None;
    for (length, byte) in tag.iter().enumerate() {
        match (quote, byte) {
            (Some(open), byte) if open == *byte => quote = None,
            (None, b'"' | b'\'') => quote = Some(*byte),
            (None, b'>') => return Some(at + length + 1),
            _ => {}
        }
    }
    None
}

/// Read `text` once, following every spelling begun: how many letters
/// are read by a place, and where the first of them began. Each such
/// state is met once, however many ways lead to it. `told` says whether
/// to read on.
fn follow(text: &str, value: &[char], told: &mut dyn FnMut(usize, usize) -> bool) {
    let Some(first) = value.first() else {
        return;
    };
    let leads: Vec<u8> = std::iter::once(*first)
        .chain(alike(*first))
        .map(|letter| letter.encode_utf8(&mut [0; 4]).as_bytes()[0])
        .collect();
    let bytes = text.as_bytes();
    let begins = |byte: u8| {
        leads.contains(&byte)
            || matches!(byte, b'%' | b'\\' | b'&')
            || (byte == b'+' && *first == ' ')
            || (byte == b'\r' && *first == '\n')
    };
    let mut begun: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut at = 0;
    loop {
        if begun.is_empty() {
            match bytes[at..].iter().position(|byte| begins(*byte)) {
                Some(skipped) => at += skipped,
                None => return,
            }
        }
        if bytes.get(at).is_some_and(|byte| begins(*byte)) {
            begun.insert((at, 0), at);
        }
        let mut tag = None;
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
            // An element an editor put inside the value, or one that is
            // its line's.
            if read > 0
                && bytes.get(at) == Some(&b'<')
                && let Some(end) = *tag.get_or_insert_with(|| tag_end(bytes, at))
            {
                go(end, read);
                if *letter == '\n' {
                    go(end, read + 1);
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
    ('€', "euro"),
];
