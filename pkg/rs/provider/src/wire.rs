//! The provider wire: the NDJSON frames both transports carry — the
//! subprocess over its stdin/stdout, the session's callback inside its
//! `provider_call` event and `provide` command.

use serde_json::{Value, json};

/// The one protocol version there is.
pub const VERSION: u64 = 1;

/// The provider's first line: who it is and which ops it serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub provider: String,
    pub ops: Vec<String>,
}

/// Parse the provider-speaks-first `hello`. A wrong version, a wrong
/// type, a missing name or a malformed ops list is a protocol break.
pub fn parse_hello(line: &str) -> Result<Hello, String> {
    let value = serde_json::from_str::<Value>(line)
        .map_err(|error| format!("the hello is not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "the hello is no JSON object".to_owned())?;
    if object.get("v") != Some(&json!(VERSION)) {
        return Err(format!(
            "the hello names v {:?}, not {VERSION}",
            object.get("v")
        ));
    }
    if object.get("type").and_then(Value::as_str) != Some("hello") {
        return Err(format!(
            "the first line's type is {:?}, not hello",
            object.get("type")
        ));
    }
    let provider = object
        .get("provider")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "the hello names no provider".to_owned())?
        .to_owned();
    let ops = object
        .get("ops")
        .and_then(Value::as_array)
        .ok_or_else(|| "the hello declares no ops list".to_owned())?
        .iter()
        .map(|op| {
            op.as_str()
                .filter(|op| !op.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| "the ops list holds a non-string entry".to_owned())
        })
        .collect::<Result<Vec<String>, String>>()?;
    Ok(Hello { provider, ops })
}

/// One call frame as webprobe writes it, one NDJSON line.
pub fn call_frame(
    id: &str,
    op: &str,
    input: &[(String, Value)],
    deadline_ms: u64,
    run: &str,
    step: &str,
) -> String {
    let input: serde_json::Map<String, Value> = input
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let frame = json!({
        "v": VERSION,
        "type": "call",
        "id": id,
        "op": op,
        "input": Value::Object(input),
        "deadline_ms": deadline_ms,
        "run": run,
        "step": step,
    });
    let mut line = serde_json::to_string(&frame).unwrap_or_default();
    line.push('\n');
    line
}

/// One answer, as either transport carries it: `ok:true` with a value,
/// or `ok:false` with the provider's own error.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The call the answer names: the frame's `id`, or the session
    /// command's `call`.
    pub id: String,
    pub ok: bool,
    pub value: Option<Value>,
    pub error: Option<(String, String)>,
    /// The answer marks its value secret; never the reverse of another
    /// marking.
    pub secret: bool,
}

/// Parse a `result` frame off the provider's stdout.
pub fn parse_result(line: &str) -> Result<Answer, String> {
    let value = serde_json::from_str::<Value>(line)
        .map_err(|error| format!("the reply is not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "the reply is no JSON object".to_owned())?;
    if object.get("v") != Some(&json!(VERSION)) {
        return Err(format!(
            "the reply names v {:?}, not {VERSION}",
            object.get("v")
        ));
    }
    if object.get("type").and_then(Value::as_str) != Some("result") {
        return Err(format!(
            "the reply's type is {:?}, not result",
            object.get("type")
        ));
    }
    answer_of(object, "id")
}

/// Parse a session client's `provide` answer, keyed by `call`.
pub fn parse_provide(answer: &Value) -> Result<Answer, String> {
    let object = answer
        .as_object()
        .ok_or_else(|| "the provide answer is no JSON object".to_owned())?;
    if object.get("type").and_then(Value::as_str) != Some("provide") {
        return Err("the answer's type is not provide".to_owned());
    }
    answer_of(object, "call")
}

/// The shared answer body: `ok` decides between `value` and `error`.
fn answer_of(object: &serde_json::Map<String, Value>, id_field: &str) -> Result<Answer, String> {
    let id = object
        .get(id_field)
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| format!("the answer names no {id_field}"))?
        .to_owned();
    let ok = object
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| "the answer names no ok".to_owned())?;
    let secret = object.get("secret").and_then(Value::as_bool) == Some(true);
    if ok {
        let value = object.get("value").cloned().ok_or_else(|| {
            "the answer is ok but carries no value; there is no default value on a miss".to_owned()
        })?;
        return Ok(Answer {
            id,
            ok,
            value: Some(value),
            error: None,
            secret,
        });
    }
    let error = object
        .get("error")
        .and_then(Value::as_object)
        .ok_or_else(|| "the answer is not ok but carries no error object".to_owned())?;
    let code = error
        .get("code")
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
        .ok_or_else(|| "the answer's error names no code".to_owned())?
        .to_owned();
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(Answer {
        id,
        ok,
        value: None,
        error: Some((code, message)),
        secret,
    })
}
