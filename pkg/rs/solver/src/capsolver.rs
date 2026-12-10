//! The CapSolver client: one task in, one solution or one named
//! failure out, over the vendor's documented `createTask` and
//! `getTaskResult` endpoints.
//!
//! The key is never part of an error, a solution or a log line: every
//! text the vendor answers is passed through [`Client::redact`] before
//! it is shown.

use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use thiserror::Error;

use crate::ledger::Kind;

/// CapSolver's API, the only endpoint the production client talks to.
pub const PRODUCTION: &str = "https://api.capsolver.com";

/// How often `getTaskResult` is polled (the limit table's
/// `SOLVER_POLL_MS`).
const POLL: Duration = Duration::from_millis(crate::POLL_MS);

/// How long one request to the vendor may take (the limit table's
/// `SOLVER_REQUEST_TIMEOUT_MS`).
const REQUEST: Duration = Duration::from_millis(crate::REQUEST_TIMEOUT_MS);

/// One solve task, as the vendor's documentation names its type. A
/// kind without a documented task has no variant here.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Task {
    /// `AntiCloudflareTask`: Cloudflare's full-page challenge. The
    /// vendor documents no proxyless form, because the clearance it
    /// returns is bound to the proxy's address.
    CloudflareChallenge {
        website_url: String,
        /// `ip:port:user:pass`, `http:ip:port:user:pwd` or
        /// `http://user:pwd@ip:port`.
        proxy: String,
        user_agent: Option<String>,
    },
    /// `AntiTurnstileTaskProxyLess`: a Turnstile widget.
    Turnstile {
        website_url: String,
        website_key: String,
    },
    /// `ReCaptchaV2TaskProxyLess`: a reCAPTCHA v2 widget.
    RecaptchaV2 {
        website_url: String,
        website_key: String,
    },
}

impl Task {
    /// The challenge kind the task solves.
    pub fn kind(&self) -> Kind {
        match self {
            Task::CloudflareChallenge { .. } => Kind::CloudflareChallenge,
            Task::Turnstile { .. } => Kind::Turnstile,
            Task::RecaptchaV2 { .. } => Kind::RecaptchaV2,
        }
    }

    /// The vendor's name for the task's type, for log lines.
    pub fn type_name(&self) -> &'static str {
        match self {
            Task::CloudflareChallenge { .. } => "AntiCloudflareTask",
            Task::Turnstile { .. } => "AntiTurnstileTaskProxyLess",
            Task::RecaptchaV2 { .. } => "ReCaptchaV2TaskProxyLess",
        }
    }

    /// The `task` object of a `createTask` request.
    fn body(&self) -> Json {
        match self {
            Task::CloudflareChallenge {
                website_url,
                proxy,
                user_agent,
            } => json!({
                "type": "AntiCloudflareTask",
                "websiteURL": website_url,
                "proxy": proxy,
                "userAgent": user_agent,
            }),
            Task::Turnstile {
                website_url,
                website_key,
            } => json!({
                "type": "AntiTurnstileTaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
            }),
            Task::RecaptchaV2 {
                website_url,
                website_key,
            } => json!({
                "type": "ReCaptchaV2TaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
            }),
        }
    }
}

/// What the vendor solved: the token, the cookies a challenge task
/// returns (`cf_clearance`), and the user agent the solution is bound
/// to, when the vendor names one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Solution {
    pub token: String,
    pub cookies: Vec<(String, String)>,
    pub user_agent: Option<String>,
}

/// Why a solve did not produce a solution. The key is in none of these.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SolveError {
    /// The vendor refused to create the task: a wrong key, no balance,
    /// a task it does not support.
    #[error("CapSolver refused the task: {code}: {description}")]
    Refused { code: String, description: String },
    /// The vendor accepted the task and then failed it.
    #[error("CapSolver failed the task: {code}: {description}")]
    Failed { code: String, description: String },
    /// A request did not complete, or answered a status that is not
    /// success.
    #[error("CapSolver could not be reached: {0}")]
    Transport(String),
    /// The vendor answered a shape its API does not document.
    #[error("CapSolver answered a shape its API does not document: {0}")]
    Response(String),
    /// The step's time ran out: nothing was sent when none was left
    /// when the solve started.
    #[error("the step's time ran out before the solve finished ({0} ms was given to it)")]
    Timeout(u64),
}

/// A client of one CapSolver-compatible API with one key.
#[derive(Clone)]
pub struct Client {
    http: ureq::Agent,
    base: String,
    key: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Client {
    /// The client of CapSolver's API, with the key from the
    /// environment.
    pub fn production(key: impl Into<String>) -> Self {
        Self::at(PRODUCTION, key)
    }

    /// A client of the API at `base`: CapSolver's, or a stub a test
    /// runs on loopback. No trailing slash.
    pub fn at(base: &str, key: impl Into<String>) -> Self {
        let http: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(REQUEST))
            .timeout_recv_body(Some(REQUEST))
            .build()
            .into();
        Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            key: key.into(),
        }
    }

    /// `text` with every occurrence of the key replaced, for whatever
    /// the vendor answered and is about to be shown.
    pub fn redact(&self, text: &str) -> String {
        if self.key.is_empty() {
            text.to_owned()
        } else {
            text.replace(&self.key, "[credential]")
        }
    }

    /// Create the task and wait for its solution, within `budget`.
    /// `pause` waits between polls; a test passes a pause that returns
    /// at once.
    pub fn solve(
        &self,
        task: &Task,
        budget: Duration,
        pause: &dyn Fn(Duration),
    ) -> Result<Solution, SolveError> {
        let started = Instant::now();
        // Nothing is sent when there is no time to wait for an answer.
        if budget.is_zero() {
            return Err(SolveError::Timeout(0));
        }
        let (created, error) = self.post(
            "/createTask",
            &json!({ "clientKey": self.key, "task": task.body() }),
        )?;
        if let Some((code, description)) = error {
            return Err(SolveError::Refused { code, description });
        }
        let Some(task_id) = created.get("taskId").and_then(Json::as_str) else {
            // A synchronous task answers its solution with its creation.
            if created.get("status").and_then(Json::as_str) == Some("ready")
                && let Some(solution) = created.get("solution")
            {
                return solution_of(solution);
            }
            return Err(SolveError::Response(
                "createTask named no taskId".to_owned(),
            ));
        };
        loop {
            let left = budget.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(SolveError::Timeout(budget.as_millis() as u64));
            }
            let (answer, error) = self.post(
                "/getTaskResult",
                &json!({ "clientKey": self.key, "taskId": task_id }),
            )?;
            if let Some((code, description)) = error {
                // The task was accepted, so this is a task that failed,
                // never a refused one.
                return Err(SolveError::Failed { code, description });
            }
            match answer.get("status").and_then(Json::as_str) {
                Some("ready") => {
                    return answer
                        .get("solution")
                        .ok_or_else(|| {
                            SolveError::Response("a ready task named no solution".into())
                        })
                        .and_then(solution_of);
                }
                // The samples on every task page check this status; the
                // status table does not list it.
                Some("failed") => {
                    return Err(SolveError::Failed {
                        code: word(answer.get("errorCode")).unwrap_or_default(),
                        description: word(answer.get("errorDescription"))
                            .unwrap_or_else(|| "the task failed".to_owned()),
                    });
                }
                Some("idle" | "processing") => {}
                _ => {
                    return Err(SolveError::Response(format!(
                        "getTaskResult named the status {:?}",
                        answer.get("status")
                    )));
                }
            }
            let wait = POLL.min(budget.saturating_sub(started.elapsed()));
            if wait.is_zero() {
                return Err(SolveError::Timeout(budget.as_millis() as u64));
            }
            pause(wait);
        }
    }

    /// One POST to the API: the answer, and the vendor's error envelope
    /// (`errorCode`, `errorDescription`) when it carried one. The key is
    /// redacted out of any text kept.
    fn post(
        &self,
        path: &str,
        body: &Json,
    ) -> Result<(Json, Option<(String, String)>), SolveError> {
        let text = serde_json::to_string(body)
            .map_err(|error| SolveError::Response(format!("the request: {error}")))?;
        let request = self
            .http
            .post(format!("{}{path}", self.base))
            .header("Content-Type", "application/json")
            .send(text)
            .map_err(|error| SolveError::Transport(self.redact(&error.to_string())))?;
        let status = request.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(SolveError::Transport(match status {
                401 => "HTTP 401: the CapSolver key is not accepted".to_owned(),
                _ => format!("HTTP {status}"),
            }));
        }
        let mut body = String::new();
        {
            use std::io::Read as _;
            let mut reader = request.into_body().into_with_config().reader();
            reader
                .read_to_string(&mut body)
                .map_err(|error| SolveError::Transport(self.redact(&error.to_string())))?;
        }
        let answer: Json = serde_json::from_str(&body)
            .map_err(|error| SolveError::Transport(self.redact(&format!("the body: {error}"))))?;
        if answer.get("errorId").and_then(Json::as_i64) != Some(0) {
            let envelope = Some((
                word(answer.get("errorCode")).unwrap_or_default(),
                word(answer.get("errorDescription"))
                    .map(|text| self.redact(&text))
                    .unwrap_or_default(),
            ));
            return Ok((answer, envelope));
        }
        Ok((answer, None))
    }
}

/// A JSON string, or `None`; the vendor writes `null` and `""` for an
/// absent field alike.
fn word(value: Option<&Json>) -> Option<String> {
    value
        .and_then(Json::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// The solution object of a ready task. The token is `token` for a
/// Turnstile or challenge task and `gRecaptchaResponse` for a reCAPTCHA
/// one; a challenge task's `cookies` is an object.
fn solution_of(solution: &Json) -> Result<Solution, SolveError> {
    let token = word(solution.get("token"))
        .or_else(|| word(solution.get("gRecaptchaResponse")))
        .ok_or_else(|| SolveError::Response("the solution named no token".to_owned()))?;
    let mut cookies = Vec::new();
    if let Some(Json::Object(jar)) = solution.get("cookies") {
        for (name, value) in jar {
            match value.as_str() {
                Some(value) => cookies.push((name.clone(), value.to_owned())),
                None => {
                    return Err(SolveError::Response(
                        "a solution cookie is not a string".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(Solution {
        token,
        cookies,
        user_agent: word(solution.get("userAgent")),
    })
}
