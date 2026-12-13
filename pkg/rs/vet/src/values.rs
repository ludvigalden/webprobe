//! What a host file's bytes become when a read binds them: the file
//! formats, json-path selection and pattern groups. Each failure is the
//! message a `host-read-unmatched` refusal carries.

use webprobe_kdl::types::FileFormat;

use crate::host::HostValue;

/// One read file's value by its format.
pub(crate) fn file_value(bytes: &[u8], format: FileFormat) -> Result<HostValue, String> {
    match format {
        FileFormat::Text => Ok(HostValue::Text(String::from_utf8_lossy(bytes).into_owned())),
        FileFormat::Lines => Ok(HostValue::Lines(
            String::from_utf8_lossy(bytes)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect(),
        )),
        FileFormat::Json => {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let document: serde_json::Value = serde_json::from_str(&text)
                .map_err(|error| format!("the file is not one json document: {error}"))?;
            Ok(HostValue::Json(document))
        }
    }
}

/// One regex capture group of a host file's text.
pub(crate) fn regex_group(text: &str, pattern: &str, group: Option<u64>) -> Result<String, String> {
    let regex = regex::Regex::new(pattern)
        .map_err(|error| format!("the pattern does not compile: {error}"))?;
    let group = group.unwrap_or(1) as usize;
    regex
        .captures(text)
        .and_then(|captures| captures.get(group).map(|found| found.as_str().to_owned()))
        .ok_or_else(|| format!("`{pattern}` matched nothing to take group {group} from"))
}

/// The value a json-path selects: `$`, `.field` steps and `[index]`
/// steps over one parsed document.
pub(crate) fn json_select(text: &str, path: &str) -> Result<serde_json::Value, String> {
    let document: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| format!("the file is not one json document: {error}"))?;
    let trimmed = path.strip_prefix('$').ok_or("a json-path starts at `$`")?;
    let mut value = document;
    let mut rest = trimmed;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let end = after.find(['.', '[']).unwrap_or(after.len());
            let field = &after[..end];
            value = value
                .get(field)
                .cloned()
                .ok_or_else(|| format!("`{path}` selects no `{field}`"))?;
            rest = &after[end..];
        } else if let Some(after) = rest.strip_prefix('[') {
            let end = after
                .find(']')
                .ok_or_else(|| format!("`{path}` opens an index it never closes"))?;
            let selector = &after[..end];
            value = if let Ok(at) = selector.parse::<usize>() {
                value
                    .get(at)
                    .cloned()
                    .ok_or_else(|| format!("`{path}` selects index {at} past the array"))?
            } else {
                let key = selector.trim_matches('"');
                value
                    .get(key)
                    .cloned()
                    .ok_or_else(|| format!("`{path}` selects no `{key}`"))?
            };
            rest = &after[end + 1..];
        } else {
            return Err(format!("`{rest}` is not a json-path step"));
        }
    }
    Ok(value)
}

/// The value a reference's path selects in a parsed document: `.field`
/// steps over objects and `[index]` steps over arrays, as the run
/// resolves the same path.
pub(crate) fn select<'a>(
    document: &'a serde_json::Value,
    path: &str,
) -> Result<&'a serde_json::Value, String> {
    let mut value = document;
    let mut rest = path;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let end = after.find(['.', '[']).unwrap_or(after.len());
            let field = &after[..end];
            value = value
                .get(field)
                .ok_or_else(|| format!("the file holds no `{field}`"))?;
            rest = &after[end..];
        } else if let Some(after) = rest.strip_prefix('[') {
            let end = after
                .find(']')
                .ok_or_else(|| format!("`{path}` opens an index it never closes"))?;
            let at: usize = after[..end]
                .parse()
                .map_err(|_| format!("`{path}` indexes with a non-number"))?;
            value = value
                .get(at)
                .ok_or_else(|| format!("the list holds fewer than {} values", at + 1))?;
            rest = &after[end + 1..];
        } else {
            return Err(format!("`{rest}` is not a path step"));
        }
    }
    Ok(value)
}
