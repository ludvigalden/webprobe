//! The secrets model: named secrets, the byte forms the funnel scrubs,
//! and the scan that reads text artifacts back. No public accessor
//! returns a value, so a secret never reaches output through this type.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::event::{Event, Value, VerdictRecord};
use crate::outcome::Step;
use crate::record::Elision;
use crate::spelling;
use crate::summary::{CaptureEntry, Summary};

/// Where a secret entered the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecretSource {
    /// A capture marked `secret=#true`.
    Capture,
    /// A `param secret=#true`.
    Param,
    /// A `let secret=` value.
    Let,
    /// A `provider … secret=` value.
    Provider,
    /// Every environment read, whatever it names: an `env` step, or a
    /// `secret "env:NAME"` reference.
    Env,
    /// A `secret "op://…"` reference the 1Password CLI answered.
    OnePassword,
    /// A `secret "<source>:<key>"` reference a manifest's command
    /// source answered.
    Command,
}

impl SecretSource {
    /// Every source, in table order.
    pub const ALL: [SecretSource; 7] = [
        SecretSource::Capture,
        SecretSource::Param,
        SecretSource::Let,
        SecretSource::Provider,
        SecretSource::Env,
        SecretSource::OnePassword,
        SecretSource::Command,
    ];

    /// The source as printed.
    pub fn spelling(self) -> &'static str {
        [
            "capture", "param", "let", "provider", "env", "op", "command",
        ][self as usize]
    }
}

/// The fewest bytes a secret may hold. A shorter value carries no
/// secrecy, and scrubbing it would shred every line of output.
pub const SECRET_FLOOR: usize = 4;

/// How often a text is scrubbed before what is left in it fails the run.
const PASSES: usize = 4;

/// What redaction leaves behind where a secret occurred inside a longer
/// string.
const SCRUBBED: &str = "«redacted»";

/// One byte form of one secret: its literal, URL-encoded, quoted or
/// base64 spelling, or the same of a value tainted through interpolation.
#[derive(Clone)]
struct Form {
    /// The bound secret this form derives from.
    name: String,
    /// The form's exact bytes.
    text: String,
}

/// One value to be found however its characters are escaped.
#[derive(Clone)]
struct Spelled {
    name: String,
    letters: Vec<char>,
}

/// The secrets bound in one run. `Debug` prints only the count.
#[derive(Clone, Default)]
pub struct Secrets {
    /// Every form, longest first, so a scrub never leaves part of a
    /// longer form behind a shorter one.
    forms: Vec<Form>,
    /// Every value, longest first.
    values: Vec<Spelled>,
    /// The markers redaction writes, each once.
    markers: Vec<String>,
    bound: usize,
    /// Bumped whenever a form is added (a bind or a taint), so a caller
    /// can tell the vault learned something without counting secrets.
    generation: u64,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secrets({} bound)", self.bound)
    }
}

/// Redaction could not remove every secret form from an event: the
/// secret's name or the marker text itself contains its value. The
/// event must not be written; the caller fails the run as infra.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RedactionFailed;

impl std::fmt::Display for RedactionFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("redaction-failed: secret bytes survived redaction")
    }
}

impl std::error::Error for RedactionFailed {}

/// The secrets one run binds, shared by everything that emits or scans
/// its events: the interpreter binds, the emitters redact, and the
/// leak scan reads the same registry. Clones share the registry.
#[derive(Clone, Default)]
pub struct SecretVault(Arc<std::sync::Mutex<Secrets>>);

impl From<Secrets> for SecretVault {
    fn from(secrets: Secrets) -> Self {
        Self::sealing(secrets)
    }
}

impl SecretVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Wrap an already-built registry.
    pub fn sealing(secrets: Secrets) -> Self {
        Self(Arc::new(std::sync::Mutex::new(secrets)))
    }

    /// Bind a secret from one of the ratified sources.
    pub fn bind(&self, name: &str, source: SecretSource, value: &str) {
        self.lock().bind(name, source, value);
    }

    /// Record a value derived by interpolating `name`.
    pub fn taint(&self, name: &str, derived: &str) -> bool {
        self.lock().taint(name, derived)
    }

    /// Record what an editor made of `value`: see [`Secrets::respell`].
    pub fn respell(&self, value: &str, held: &str) {
        self.lock().respell(value, held);
    }

    /// How many secrets are bound.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// A counter that grows whenever the vault gains a form, a derived
    /// one included.
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Whether `text` is, exactly, one of the bound secrets' forms.
    pub fn is_form(&self, text: &str) -> bool {
        self.lock().named_by(text).is_some()
    }

    /// Whether any form occurs in `text`.
    pub fn found_in_text(&self, text: &str) -> bool {
        self.lock().found_in_text(text)
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Whether `text` overlaps any bound secret's form: see
    /// [`Secrets::overlaps`].
    pub fn overlaps(&self, text: &str) -> bool {
        self.lock().overlaps(text)
    }

    /// The byte length of the longest form any bound secret takes: how
    /// far before a cut a reader must start so that every secret the
    /// kept text touches lies whole in what it redacts.
    pub fn widest(&self) -> usize {
        self.lock().widest()
    }

    /// Redact one event's every free-text surface against the registry
    /// as it stands.
    pub fn scrub(&self, event: &mut Event) -> Result<(), RedactionFailed> {
        redact_event(event, &self.lock())
    }

    /// Redact one free text against the registry as it stands, the
    /// same funnel an event's fields pass.
    pub fn redact(&self, text: &mut String) -> Result<(), RedactionFailed> {
        self.lock().redact_text(text)
    }

    /// Redact one string, leaving redaction markers (`«…»`) alone, so a
    /// secret that is a substring of a marker never changes a redacted
    /// line. Whether it changed.
    pub fn redact_marked(&self, text: &mut String) -> Result<bool, RedactionFailed> {
        self.lock().redact_marked(text)
    }

    /// Whether `text` holds a form of a secret outside its redaction
    /// markers.
    pub fn leaks_in_text(&self, text: &str) -> bool {
        self.lock().leaks_in_text(text)
    }

    /// Redact every object key and string leaf of `value` in place, and
    /// a number whose whole literal is a secret form (never a substring:
    /// a `seq` is not a secret because its digits occur in one). Whether
    /// any changed. This is the one number rule: the session wire and
    /// the run tree's records both apply it.
    pub fn redact_json(&self, value: &mut serde_json::Value) -> Result<bool, RedactionFailed> {
        self.lock().redact_json(value)
    }

    /// The read-back over a structured value: keys and string leaves by
    /// substring (outside markers), numbers by whole literal.
    pub fn leaks_in_json(&self, value: &serde_json::Value) -> bool {
        self.lock().leaks_in_json(value)
    }

    /// Redact the encoded JSON text of one record (a line, a document,
    /// a pretty-printed file, several lines): the rule of
    /// [`SecretVault::redact_json`] over the bytes, so a number that is
    /// a secret's whole literal becomes the string `"«secret:<name>»"`
    /// and a key or string holding a form is scrubbed. Then read back
    /// with [`SecretVault::json_leaks`]: `Err` when a form survives or
    /// a marker itself holds one, so the caller never writes the bytes.
    pub fn seal_json(&self, json: &[u8]) -> Result<Vec<u8>, RedactionFailed> {
        let secrets = self.lock();
        if secrets.is_empty() {
            return Ok(json.to_vec());
        }
        let sealed = secrets.redact_json_bytes(json)?;
        if secrets.json_leaks(&sealed) {
            return Err(RedactionFailed);
        }
        Ok(sealed)
    }

    /// The JSON-aware read-back over encoded JSON text: a form inside a
    /// key or string (outside markers) is a leak, and so is a number
    /// whose whole literal is a form; a number that only contains the
    /// digits is not.
    pub fn json_leaks(&self, json: &[u8]) -> bool {
        self.lock().json_leaks(json)
    }

    /// Redact a capture manifest's free text in place, as the summary's
    /// own is.
    pub fn scrub_captures(&self, entries: &mut [CaptureEntry]) -> Result<(), RedactionFailed> {
        let secrets = self.lock();
        if secrets.is_empty() {
            return Ok(());
        }
        entries
            .iter_mut()
            .try_for_each(|entry| redact_capture_entry(entry, &secrets))
    }

    /// Whether any bound secret's bytes occur in `bytes`: the read-back
    /// over a file before it is trusted.
    pub fn found_in(&self, bytes: &[u8]) -> bool {
        self.lock().found_in(bytes)
    }

    /// The leak scan over rendered events: each is scrubbed, rendered,
    /// and read back for secret bytes. Returns how many events still
    /// held a secret form, so a hit fails the run.
    pub fn scan(&self, events: &[Event]) -> Result<u32, RedactionFailed> {
        if self.is_empty() {
            return Ok(0);
        }
        let secrets = self.lock();
        let mut hits = 0;
        for event in events {
            let mut event = event.clone();
            redact_event(&mut event, &secrets)?;
            if secrets.event_leaks(&crate::json::ndjson_line(&event)) {
                hits += 1;
            }
        }
        Ok(hits)
    }

    /// Scrub already-recorded events against the vault as it stands now,
    /// in place, and count the events that changed: each held a form of a
    /// secret bound after it was written, which has therefore leaked
    /// wherever the event had already been sent.
    pub fn scrub_recorded(&self, events: &mut [Event]) -> Result<u32, RedactionFailed> {
        if self.is_empty() {
            return Ok(0);
        }
        let secrets = self.lock();
        let mut changed = 0;
        for event in events {
            let before = crate::json::ndjson_line(event);
            redact_event(event, &secrets)?;
            if crate::json::ndjson_line(event) != before {
                changed += 1;
            }
        }
        Ok(changed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Secrets> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Secrets {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind a secret from one of the ratified sources. Every source is
    /// redacted alike; the source is accepted so callers state it.
    pub fn bind(&mut self, name: &str, source: SecretSource, value: &str) {
        let _ = source;
        // Ahead of the sort and the markers, which `push_forms` makes.
        let marker = format!("{SCRUBBED} «secret:{name}»");
        for text in lines_of(value) {
            // A line a marker holds would fail every redaction.
            if !marker.contains(&text) && !self.forms.iter().any(|form| form.text == text) {
                self.push_letters(name, &text);
                self.forms.push(Form {
                    name: name.to_owned(),
                    text,
                });
                self.generation += 1;
            }
        }
        self.push_forms(name, value);
        self.bound += 1;
    }

    /// Record a value derived by interpolating `name`: the funnel
    /// renders it by provenance and scrubs its forms like the literal's.
    /// Returns `false` when no secret of that name is bound.
    pub fn taint(&mut self, name: &str, derived: &str) -> bool {
        if !self.forms.iter().any(|form| form.name == name) {
            return false;
        }
        self.push_forms(name, derived);
        true
    }

    /// Record what an editor holds for a `value` it was given: where that
    /// holds a secret, so does what the editor made of it, in signs no rule
    /// here foresees.
    pub fn respell(&mut self, value: &str, held: &str) {
        let held = held.trim();
        if held.len() < SECRET_FLOOR || held == value {
            return;
        }
        let text = spelling::Text::new(value);
        let mut names: Vec<String> = self
            .values
            .iter()
            .filter(|known| spelling::occurs(&text, &known.letters))
            .map(|known| known.name.clone())
            .collect();
        names.sort_unstable();
        names.dedup();
        for name in names {
            self.push_forms(&name, held);
        }
    }

    /// How many secrets are bound; their names and values never leave
    /// this type.
    pub fn len(&self) -> usize {
        self.bound
    }

    pub fn is_empty(&self) -> bool {
        self.bound == 0
    }

    fn push_forms(&mut self, name: &str, value: &str) {
        self.push_spellings(name, value);
        for text in respelled(value) {
            self.push_spellings(name, &text);
        }
        self.forms
            .sort_by(|a, b| b.text.len().cmp(&a.text.len()).then(a.text.cmp(&b.text)));
        // A marker whose name holds a form is never written (the redaction
        // refuses it), so it is no marker to skip.
        let mut names: Vec<&str> = self.forms.iter().map(|form| form.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        self.markers = std::iter::once(SCRUBBED.to_owned())
            .chain(
                names
                    .into_iter()
                    .map(|name| format!("«secret:{name}»"))
                    .filter(|marker| !self.forms.iter().any(|form| marker.contains(&form.text))),
            )
            .collect();
    }

    /// `value` as it is and in each encoding known.
    fn push_spellings(&mut self, name: &str, value: &str) {
        // A message that quotes a value escapes it.
        let quoted = format!("{value:?}");
        let escaped = quoted[1..quoted.len() - 1].to_owned();
        let mut texts = vec![value.to_owned(), url_encode(value), escaped];
        // With its padding and without, in both alphabets.
        let encoded = base64(value);
        let bare = encoded.trim_end_matches('=').to_owned();
        let safe = |text: &str| text.replace('+', "-").replace('/', "_");
        texts.extend([safe(&encoded), safe(&bare), encoded, bare]);
        self.push_letters(name, value);
        for text in texts {
            if !text.is_empty() && !self.forms.iter().any(|form| form.text == text) {
                self.forms.push(Form {
                    name: name.to_owned(),
                    text,
                });
                self.generation += 1;
            }
        }
    }

    /// `value` to be found however its characters are escaped.
    fn push_letters(&mut self, name: &str, value: &str) {
        let letters = spelling::letters(value);
        if !letters.is_empty() && !self.values.iter().any(|known| known.letters == letters) {
            self.values.push(Spelled {
                name: name.to_owned(),
                letters,
            });
            self.values
                .sort_by_key(|known| std::cmp::Reverse(known.letters.len()));
        }
    }

    /// The byte length a bound secret can take, however it is spelled;
    /// 0 with none bound.
    pub fn widest(&self) -> usize {
        /// The longest entity names, and room for a zero or two.
        const ESCAPED: usize = 20;
        let form = self.forms.first().map_or(0, |form| form.text.len());
        let spelled = self
            .values
            .first()
            .map_or(0, |value| value.letters.len() * ESCAPED);
        form.max(spelled)
    }

    fn spelled_in(&self, text: &str) -> bool {
        // A marker is no spelling of a secret that reads as a word of it.
        self.split_markers(text)
            .into_iter()
            .filter(|(marker, _)| !marker)
            .any(|(_, part)| {
                let part = spelling::Text::new(part);
                self.values
                    .iter()
                    .any(|value| spelling::occurs(&part, &value.letters))
            })
    }

    /// The name of the secret whose form or spelling the whole text is.
    fn named_by(&self, text: &str) -> Option<&str> {
        self.forms
            .iter()
            .find(|form| form.text == text)
            .map(|form| form.name.as_str())
            .or_else(|| {
                self.values
                    .iter()
                    .find(|value| spelling::whole(text, &value.letters))
                    .map(|value| value.name.as_str())
            })
    }

    /// Whether any secret's bytes occur in `bytes`: the leak scan over
    /// one text artifact. Exact-byte and case-sensitive.
    pub fn found_in(&self, bytes: &[u8]) -> bool {
        self.forms
            .iter()
            .any(|form| contains(bytes, form.text.as_bytes()))
            || self.spelled_in(&String::from_utf8_lossy(bytes))
    }

    fn found_in_text(&self, text: &str) -> bool {
        self.forms.iter().any(|form| text.contains(&form.text)) || self.spelled_in(text)
    }

    /// Whether `text` contains a bound secret's form, or is contained
    /// in one: a text that cannot be written beside the secret without
    /// giving it away, as an origin of a secret host is.
    pub fn overlaps(&self, text: &str) -> bool {
        !text.is_empty()
            && (self.found_in_text(text) || self.forms.iter().any(|form| form.text.contains(text)))
    }

    /// Redact one free-text surface in place. A field whose whole value
    /// is a secret's form renders by provenance as `«secret:<name>»`;
    /// any occurrence inside a longer string is scrubbed. Fails when a
    /// form survives, so the caller never writes the field.
    pub fn redact_text(&self, text: &mut String) -> Result<(), RedactionFailed> {
        if self.forms.is_empty() || text.is_empty() {
            return Ok(());
        }
        if let Some(name) = self.named_by(text) {
            *text = format!("«secret:{name}»");
            return self.read_back(text);
        }
        // What is scrubbed may close a tag or a quote that hid another.
        for _ in 0..PASSES {
            let mut found: Vec<(usize, usize)> = Vec::new();
            let mut from = 0;
            for (marker, part) in self.split_markers(text) {
                if !marker {
                    let part = spelling::Text::new(part);
                    for value in &self.values {
                        let ranges = spelling::ranges(&part, &value.letters);
                        found.extend(ranges.into_iter().map(|(at, to)| (from + at, from + to)));
                    }
                }
                from += part.len();
            }
            for form in self.forms.iter().filter(|form| !form.text.is_empty()) {
                let at = text.match_indices(&form.text);
                found.extend(at.map(|(start, part)| (start, start + part.len())));
            }
            found.extend(self.cut_quotes(text));
            found.extend(self.named_in_errors(text));
            if found.is_empty() {
                return Ok(());
            }
            found.sort_unstable();
            let mut out = String::with_capacity(text.len());
            let mut kept = 0;
            let mut found = found.into_iter().peekable();
            while let Some((start, mut end)) = found.next() {
                // What overlaps is withheld as one: scrubbing the shorter
                // first would leave the rest of the longer.
                while let Some((_, further)) = found.next_if(|(next, _)| *next < end) {
                    end = end.max(further);
                }
                out.push_str(&text[kept..start]);
                out.push_str(SCRUBBED);
                kept = end;
            }
            out.push_str(&text[kept..]);
            *text = out;
            if !self.found_in_text(text) {
                return Ok(());
            }
        }
        Err(RedactionFailed)
    }

    fn read_back(&self, text: &str) -> Result<(), RedactionFailed> {
        if self.found_in_text(text) {
            return Err(RedactionFailed);
        }
        Ok(())
    }

    /// What a JavaScript engine quotes of a secret where it cuts the
    /// quote, as `"madeup-one"... is not valid JSON` or `..."two-three"`
    /// does: too little of the value to be one of its forms, and maybe
    /// beside some of the page's own text.
    fn cut_quotes(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        let tails = text.match_indices("...\"").map(|(at, mark)| {
            let from = at + mark.len();
            let mut to = text.len().min(from + QUOTED);
            while !text.is_char_boundary(to) {
                to -= 1;
            }
            (from, to)
        });
        let heads = text.match_indices("\"...").map(|(to, _)| {
            let mut from = to.saturating_sub(QUOTED);
            while !text.is_char_boundary(from) {
                from += 1;
            }
            (from, to)
        });
        for (from, to) in tails.chain(heads) {
            let quote = &text[from..to];
            let ends: Vec<usize> = quote
                .char_indices()
                .map(|(at, c)| at + c.len_utf8())
                .collect();
            let held = |part: &str| self.forms.iter().any(|f| f.text.contains(part));
            for (start, _) in quote.char_indices() {
                // The shortest first: most places hold nothing, and say
                // so at once.
                let mut longest = None;
                for end in ends.iter().filter(|end| **end >= start + FLOOR) {
                    if !held(&quote[start..*end]) {
                        break;
                    }
                    longest = Some(*end);
                }
                if let Some(end) = longest {
                    found.push((from + start, from + end));
                }
            }
        }
        found
    }

    /// The words of a secret an engine's message names: what it says of
    /// source text it read, as `Unexpected identifier "madeup"` or
    /// `madeup-one is not a valid URL`, in a wording of its own. Each
    /// word of a line that reads so is looked for once, in all the forms
    /// at once.
    fn named_in_errors(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        // The forms in one, and every run of six bytes of them: a word
        // that begins with none is ruled out without a search.
        let mut held: Option<(String, HashSet<&[u8]>)> = None;
        let mut seen: HashMap<&str, bool> = HashMap::new();
        let mut at = 0;
        for line in text.split_inclusive('\n') {
            let from = at;
            at += line.len();
            if !ENGINE_SAYS.iter().any(|said| line.contains(said)) {
                continue;
            }
            let (joined, starts) = held.get_or_insert_with(|| {
                let forms: Vec<&str> = self.forms.iter().map(|f| f.text.as_str()).collect();
                let starts = forms.iter().flat_map(|f| f.as_bytes().windows(FLOOR));
                (forms.join("\n"), starts.collect())
            });
            let bare = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`');
            let name = |c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$'));
            // What stands between blanks and quotes, whole and without
            // the punctuation around it, and each name in it.
            for word in line.split(bare) {
                let trimmed = word.trim_matches(|c: char| c.is_ascii_punctuation());
                for part in [word, trimmed].into_iter().chain(word.split(name)) {
                    if part.len() < FLOOR
                        || !*seen.entry(part).or_insert_with(|| {
                            starts.contains(&part.as_bytes()[..FLOOR]) && joined.contains(part)
                        })
                    {
                        continue;
                    }
                    let start = from + (part.as_ptr() as usize - line.as_ptr() as usize);
                    found.push((start, start + part.len()));
                }
            }
        }
        found
    }

    /// See [`SecretVault::redact_marked`].
    fn redact_marked(&self, text: &mut String) -> Result<bool, RedactionFailed> {
        let before = text.clone();
        if !text.contains('«') {
            self.redact_text(text)?;
            return Ok(*text != before);
        }
        let mut out = String::with_capacity(text.len());
        for (marker, part) in self.split_markers(&before) {
            if marker {
                out.push_str(part);
            } else {
                let mut piece = part.to_owned();
                self.redact_text(&mut piece)?;
                out.push_str(&piece);
            }
        }
        *text = out;
        Ok(*text != before)
    }

    /// `text` split into the redaction markers this vault writes (flagged
    /// `true`) and the rest. Only the exact forms count: `«redacted»` and
    /// `«secret:<name>»` for a bound secret's own name. Any other text in
    /// guillemets is ordinary text, so a secret between them is found.
    fn split_markers<'a>(&self, text: &'a str) -> Vec<(bool, &'a str)> {
        let mut parts = Vec::new();
        let (mut from, mut at) = (0, 0);
        while let Some(open) = text[at..].find('«').map(|open| at + open) {
            match self
                .markers
                .iter()
                .find(|marker| text[open..].starts_with(marker.as_str()))
            {
                Some(marker) => {
                    if open > from {
                        parts.push((false, &text[from..open]));
                    }
                    let end = open + marker.len();
                    parts.push((true, &text[open..end]));
                    from = end;
                    at = end;
                }
                None => at = open + '«'.len_utf8(),
            }
        }
        if from < text.len() {
            parts.push((false, &text[from..]));
        }
        parts
    }

    fn leaks_in_text(&self, text: &str) -> bool {
        self.split_markers(text)
            .into_iter()
            .any(|(marker, part)| !marker && self.found_in_text(part))
    }

    /// The marker a number's literal is written as, when the whole
    /// literal is a secret's form. `Err` when the marker would itself
    /// hold a form (a secret named like its value).
    fn number_marker(&self, literal: &str, page: bool) -> Result<Option<String>, RedactionFailed> {
        let short = page && self.forms.iter().any(|form| form.text == literal);
        if !short && !self.numbers(literal) {
            return Ok(None);
        }
        let mut text = literal.to_owned();
        self.redact_text(&mut text)?;
        Ok(Some(text))
    }

    fn redact_json(&self, value: &mut serde_json::Value) -> Result<bool, RedactionFailed> {
        use serde_json::Value;
        match value {
            Value::String(text) => self.redact_marked(text),
            Value::Number(number) => match self.number_marker(&number.to_string(), false)? {
                Some(marker) => {
                    *value = Value::String(marker);
                    Ok(true)
                }
                None => Ok(false),
            },
            Value::Array(items) => {
                let mut changed = false;
                for item in items {
                    changed |= self.redact_json(item)?;
                }
                Ok(changed)
            }
            Value::Object(map) => {
                let mut changed = false;
                let mut rebuilt = serde_json::Map::new();
                for (mut key, mut item) in std::mem::take(map) {
                    changed |= self.redact_marked(&mut key)?;
                    changed |= self.redact_json(&mut item)?;
                    rebuilt.insert(key, item);
                }
                *map = rebuilt;
                Ok(changed)
            }
            _ => Ok(false),
        }
    }

    fn leaks_in_json(&self, value: &serde_json::Value) -> bool {
        use serde_json::Value;
        match value {
            Value::String(leaf) => self.leaks_in_text(leaf),
            Value::Number(number) => self.numbers(&number.to_string()),
            Value::Array(items) => items.iter().any(|item| self.leaks_in_json(item)),
            Value::Object(map) => map
                .iter()
                .any(|(key, item)| self.leaks_in_text(key) || self.leaks_in_json(item)),
            _ => false,
        }
    }

    /// See [`SecretVault::seal_json`], without the read-back.
    fn redact_json_bytes(&self, json: &[u8]) -> Result<Vec<u8>, RedactionFailed> {
        let mut out = Vec::with_capacity(json.len());
        let mut at = 0;
        for (kind, start, end) in json_tokens(json) {
            out.extend_from_slice(&json[at..start]);
            at = end;
            let token = &json[start..end];
            let replaced = match kind {
                Token::Number => match std::str::from_utf8(token)
                    .ok()
                    .map(|literal| self.number_marker(literal, false))
                    .transpose()?
                    .flatten()
                {
                    Some(marker) => serde_json::to_string(&marker).ok(),
                    None => None,
                },
                Token::Str => match serde_json::from_slice::<String>(token) {
                    Ok(mut text) => {
                        if self.redact_marked(&mut text)? {
                            serde_json::to_string(&text).ok()
                        } else {
                            None
                        }
                    }
                    Err(_) => None,
                },
            };
            match replaced {
                Some(text) => out.extend_from_slice(text.as_bytes()),
                None => out.extend_from_slice(token),
            }
        }
        out.extend_from_slice(&json[at..]);
        Ok(out)
    }

    /// Whether a number's whole literal is a secret's form. A piece of a
    /// secret may be shorter than any secret, a status or a count, and
    /// such a number is met by chance.
    fn numbers(&self, literal: &str) -> bool {
        literal.len() >= SECRET_FLOOR && self.forms.iter().any(|form| form.text == literal)
    }

    /// Whether a text of a redacted event still holds a form. Its numbers
    /// are no page's: what is left of them webprobe measured or counted.
    fn event_leaks(&self, json: &[u8]) -> bool {
        json_tokens(json).into_iter().any(|(kind, start, end)| {
            let text = serde_json::from_slice::<String>(&json[start..end]);
            matches!(kind, Token::Str)
                && (self.leaks_in_text(&String::from_utf8_lossy(&json[start..end]))
                    || text.is_ok_and(|text| self.leaks_in_text(&text)))
        })
    }

    fn json_leaks(&self, json: &[u8]) -> bool {
        json_tokens(json).into_iter().any(|(kind, start, end)| {
            let token = &json[start..end];
            match kind {
                Token::Number => std::str::from_utf8(token).is_ok_and(|text| self.numbers(text)),
                Token::Str => {
                    let raw = String::from_utf8_lossy(token);
                    self.leaks_in_text(&raw)
                        || serde_json::from_slice::<String>(token)
                            .is_ok_and(|text| self.leaks_in_text(&text))
                }
            }
        })
    }

    fn redact_opt(&self, text: &mut Option<String>) -> Result<(), RedactionFailed> {
        match text {
            Some(text) => self.redact_text(text),
            None => Ok(()),
        }
    }
}

/// What a JSON text's scan finds worth looking at.
#[derive(Clone, Copy)]
enum Token {
    /// A string, quotes included: a key or a leaf.
    Str,
    /// A number, as written.
    Number,
}

/// The strings and numbers of encoded JSON (any whitespace, any number
/// of values), each with its byte range. Everything else is skipped.
fn json_tokens(json: &[u8]) -> Vec<(Token, usize, usize)> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < json.len() {
        match json[at] {
            b'"' => {
                let start = at;
                at += 1;
                while at < json.len() && json[at] != b'"' {
                    at += if json[at] == b'\\' { 2 } else { 1 };
                }
                at = (at + 1).min(json.len());
                tokens.push((Token::Str, start, at));
            }
            b'0'..=b'9' | b'-' => {
                let start = at;
                while at < json.len()
                    && matches!(json[at], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    at += 1;
                }
                tokens.push((Token::Number, start, at));
            }
            _ => at += 1,
        }
    }
    tokens
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// RFC 3986 percent-encoding: every byte outside the unreserved set,
/// uppercase hex. The `${…|url}` filter renders with this same
/// function, so an encoded secret is always a registered form.
pub fn url_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            byte => {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0xf) as usize] as char);
            }
        }
    }
    out
}

/// One URL path segment of `value`, as the `${…|path}` filter renders
/// it: [`url_encode`]'s bytes (so `/`, `\\`, `@`, `?`, `#` and `%` are
/// encoded and cannot move the address, and an encoded secret is the
/// registered form), or `None` for a value that is empty, `.` or `..`.
/// Those three would still change the path once placed: an empty
/// segment joins its neighbours, and a browser resolves `.` and `..`
/// (and their percent-encoded spellings) as dot segments that climb.
#[must_use]
pub fn path_segment(value: &str) -> Option<String> {
    (!matches!(value, "" | "." | "..")).then(|| url_encode(value))
}

/// Standard base64, with padding.
fn base64(value: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = (u32::from(chunk[0]) << 16)
            | chunk.get(1).map_or(0, |b| u32::from(*b) << 8)
            | chunk.get(2).map_or(0, |b| u32::from(*b));
        out.push(TABLE[(triple >> 18 & 0x3f) as usize] as char);
        out.push(TABLE[(triple >> 12 & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6 & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Redact one event's every free-text surface: the step record, refusal
/// message, note text or verdict. Structural fields (event numbers,
/// statuses, codes) carry no author text.
pub(crate) fn redact_event(event: &mut Event, secrets: &Secrets) -> Result<(), RedactionFailed> {
    if secrets.is_empty() {
        return Ok(());
    }
    match event {
        Event::Step(step) => redact_step(step, secrets),
        Event::Refusal(refusal) => {
            secrets.redact_text(&mut refusal.source)?;
            secrets.redact_text(&mut refusal.message)?;
            refusal
                .notes
                .iter_mut()
                .try_for_each(|note| secrets.redact_text(note))
        }
        Event::Note(note) => secrets.redact_text(&mut note.text),
        Event::Progress(progress) => progress
            .texts_mut()
            .into_iter()
            .try_for_each(|text| secrets.redact_text(text)),
        Event::Verdict(record) => redact_verdict(record, secrets),
    }
}

fn redact_step(step: &mut Step, secrets: &Secrets) -> Result<(), RedactionFailed> {
    let detail = step.detail_mut();
    secrets.redact_text(&mut detail.path)?;
    secrets.redact_text(&mut detail.node)?;
    secrets.redact_opt(&mut detail.label)?;
    secrets.redact_opt(&mut detail.observed)?;
    secrets.redact_opt(&mut detail.class)?;
    if let Some(expected) = &mut detail.expected {
        secrets.redact_text(&mut expected.op)?;
        secrets.redact_text(&mut expected.value)?;
        secrets.redact_opt(&mut expected.tol)?;
    }
    if let Some(capture) = &mut detail.capture {
        secrets.redact_text(&mut capture.name)?;
        secrets.redact_text(&mut capture.kind)?;
        secrets.redact_opt(&mut capture.media_type)?;
        if let Some(inline) = &mut capture.inline {
            redact_value(inline, secrets, true)?;
        }
    }
    for artifact in &mut detail.artifacts {
        secrets.redact_text(&mut artifact.rel)?;
        secrets.redact_opt(&mut artifact.media_type)?;
        if let Some(download) = &mut artifact.download {
            secrets.redact_opt(&mut download.url)?;
            secrets.redact_opt(&mut download.suggested_name)?;
        }
    }
    for elision in step.elisions_mut() {
        redact_elision(elision, secrets)?;
    }
    Ok(())
}

fn redact_elision(elision: &mut Elision, secrets: &Secrets) -> Result<(), RedactionFailed> {
    match elision {
        Elision::DurationWait { reason, .. } | Elision::Eval { reason, .. } => {
            secrets.redact_text(reason)
        }
        _ => Ok(()),
    }
}

fn redact_verdict(record: &mut VerdictRecord, secrets: &Secrets) -> Result<(), RedactionFailed> {
    secrets.redact_text(record.reason_mut())?;
    for (name, value) in record.fields_mut() {
        secrets.redact_text(name)?;
        redact_value(value, secrets, false)?;
    }
    for line in record.lines_mut() {
        secrets.redact_text(line)?;
    }
    if let Some(summary) = record.summary_mut() {
        redact_summary(summary, secrets)?;
    }
    Ok(())
}

/// `page` says that the value is the page's word, whose numbers may be a
/// piece of a secret however short; webprobe's own only by chance.
fn redact_value(value: &mut Value, secrets: &Secrets, page: bool) -> Result<(), RedactionFailed> {
    match value {
        Value::Str(text) => secrets.redact_text(text),
        Value::List(items) => items
            .iter_mut()
            .try_for_each(|item| redact_value(item, secrets, page)),
        Value::Map(pairs) => pairs.iter_mut().try_for_each(|(name, value)| {
            secrets.redact_text(name)?;
            redact_value(value, secrets, page)
        }),
        // A number whose whole literal is a secret's form is not a
        // number any more: it becomes the redacted text. One that only
        // contains the digits is left alone, as on the wire.
        Value::Int(number) => {
            if let Some(marker) = secrets.number_marker(&number.to_string(), page)? {
                *value = Value::Str(marker);
            }
            Ok(())
        }
        Value::Number(literal) => {
            if let Some(marker) = secrets.number_marker(literal, page)? {
                *value = Value::Str(marker);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn redact_summary(summary: &mut Summary, secrets: &Secrets) -> Result<(), RedactionFailed> {
    secrets.redact_text(&mut summary.runid)?;
    secrets.redact_text(&mut summary.precedence_reason)?;
    secrets.redact_opt(&mut summary.class)?;
    secrets.redact_opt(&mut summary.class_source)?;
    secrets.redact_opt(&mut summary.input_sha256)?;
    for entry in &mut summary.declared {
        secrets.redact_text(&mut entry.path)?;
        redact_elision(&mut entry.elision, secrets)?;
    }
    for cell in &mut summary.cells {
        secrets.redact_text(&mut cell.id)?;
        if let Some(elision) = &mut cell.elision {
            redact_elision(elision, secrets)?;
        }
    }
    if let Some(grant) = &mut summary.grant {
        secrets.redact_text(&mut grant.id)?;
        secrets.redact_text(&mut grant.reservation)?;
    }
    for entry in &mut summary.captures {
        redact_capture_entry(entry, secrets)?;
    }
    Ok(())
}

fn redact_capture_entry(
    entry: &mut CaptureEntry,
    secrets: &Secrets,
) -> Result<(), RedactionFailed> {
    secrets.redact_text(&mut entry.name)?;
    secrets.redact_text(&mut entry.kind)?;
    secrets.redact_text(&mut entry.step)?;
    secrets.redact_opt(&mut entry.rel)?;
    secrets.redact_opt(&mut entry.media_type)?;
    if let Some(inline) = &mut entry.inline {
        redact_value(inline, secrets, true)?;
    }
    Ok(())
}

/// What is left of a value must still be long enough to be no chance
/// match.
const FLOOR: usize = 6;

/// What a line holds when an engine, or a script passing its words on,
/// names source text it could not take.
const ENGINE_SAYS: [&str; 10] = [
    "Error: ",
    " is not defined",
    "Unexpected ",
    "Can't find variable",
    "Invalid regular expression",
    "Invalid flags",
    "is not a valid",
    "cannot be parsed",
    "(reading '",
    "access property",
];

/// The longest quote an engine cuts a source text to, with room.
const QUOTED: usize = 64;

/// Each line of a value of several, or of one with blanks around it, as
/// it stands alone: a page trims it, or respaces it, and a message quotes
/// one line of it. A JSON value's own strings of several lines, a key in
/// a credential file say, give theirs too.
fn lines_of(value: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut add = |value: &str| {
        for line in value.lines().map(str::trim) {
            if line.len() >= FLOOR {
                lines.push(line.to_owned());
                let words = line.split_whitespace().collect::<Vec<_>>().join(" ");
                if words != line && words.len() >= FLOOR - 2 {
                    lines.push(words);
                }
            }
        }
    };
    if value.contains(['\n', '\r']) || value.trim() != value {
        add(value);
    }
    if value.trim_start().starts_with(['{', '[']) {
        let mut held: Vec<serde_json::Value> = serde_json::from_str(value).into_iter().collect();
        while let Some(next) = held.pop() {
            match next {
                serde_json::Value::String(text) if text.contains('\n') => add(&text),
                serde_json::Value::Array(items) => held.extend(items),
                serde_json::Value::Object(fields) => held.extend(fields.into_values()),
                _ => {}
            }
        }
    }
    lines
}

/// How webprobe's own reads and a browser write a value that holds blanks
/// or stands in a host name: a text read makes one space of every run of
/// blanks, an address drops the line breaks, a host is written small, and
/// an editor that makes a paragraph of each word leaves none between them.
fn respelled(value: &str) -> Vec<String> {
    let one_space = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let no_breaks: String = value
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
        .collect();
    // A run of blanks read as one may leave a value under the floor that
    // was not under it: two words of it are still no chance match.
    let shorter = value.len() >= FLOOR;
    let mut spelled = vec![no_breaks];
    let no_blanks: String = value.split_whitespace().collect();
    if no_blanks.len() >= 8 {
        spelled.push(no_blanks);
    }
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        spelled.push(value.to_ascii_lowercase());
    }
    spelled.retain(|text| text != value && text.len() >= FLOOR);
    if shorter && one_space != value && one_space.len() >= FLOOR - 2 {
        spelled.push(one_space);
    }
    spelled
}
