//! `--attach`: what a run or a session in a browser somebody else
//! started may do there. The browser holds a person's sign-ins, so what
//! reaches past the tabs webprobe opens is refused before anything
//! starts, each by name and place.

use webprobe_driver::attach::Endpoint;
use webprobe_kdl::types::Button;
use webprobe_plan::{Program, Step};

/// The variable that permits `--attach`. A tool host that hands a tool
/// only the variables its declaration names thereby decides whether the
/// tool may attach, whatever its arguments say.
pub(crate) const ALLOW_ENV: &str = "WEBPROBE_ALLOW_ATTACH";

/// The `--attach` value parser.
pub(crate) fn endpoint_of(word: &str) -> Result<Endpoint, String> {
    Endpoint::parse(word)
}

/// Whether the environment permits attaching, else what to tell the
/// caller.
pub(crate) fn permitted() -> Result<(), String> {
    match std::env::var(ALLOW_ENV) {
        Ok(value) if value == "1" => Ok(()),
        _ => Err(format!(
            "--attach works in a browser that may hold somebody's sign-ins, so it also needs \
             {ALLOW_ENV}=1 in the environment; nothing is attached"
        )),
    }
}

/// The first launch option that cannot stand beside `--attach`, which
/// launches nothing.
pub(crate) fn beside(options: &[(&str, bool)]) -> Result<(), String> {
    match options.iter().find(|(_, given)| *given) {
        None => Ok(()),
        Some((flag, _)) => Err(format!(
            "{flag} is about a browser webprobe starts, so it cannot combine with --attach, \
             which starts none"
        )),
    }
}

/// Why `program` cannot run in an attached browser: each header, option
/// and step that would act on more than webprobe's own tabs there.
pub(crate) fn refusals(program: &Program) -> Vec<String> {
    let mut found = Vec::new();
    let process = &program.process;
    for (name, given) in [
        ("persistent-profile", process.persistent_profile.is_some()),
        ("extension", process.extension.is_some()),
        ("client-cert", !process.client_certs.is_empty()),
        ("proxy", process.proxy.is_some()),
        ("ignore-https-errors", process.ignore_https_errors),
    ] {
        if given {
            found.push(format!(
                "`{name}` belongs to the browser process, which --attach leaves as it is"
            ));
        }
    }
    if !program.allow_hosts.is_empty() {
        found.push(
            "`allow-hosts` cannot be kept in an attached browser: a worker or a socket of its \
             profile would go past the guard"
                .to_owned(),
        );
    }
    walk(&program.body, &mut found);
    found
}

fn walk(steps: &[Step], found: &mut Vec<String>) {
    for step in steps {
        if let Some(why) = refusal(step) {
            let site = crate::exec::site_of(step);
            found.push(format!(
                "{}:{}:{}: `{}` {why}",
                site.path,
                site.line,
                site.column,
                crate::exec::name_of(step)
            ));
        }
        if let Some(children) = step.children() {
            walk(children, found);
        }
        if let Step::If {
            then, otherwise, ..
        } = step
        {
            walk(then, found);
            walk(otherwise, found);
        }
    }
}

/// What a step would do to an attached browser beyond its own tab.
fn refusal(step: &Step) -> Option<&'static str> {
    match step {
        Step::CookiesRead { .. } => {
            Some("would copy the cookies of the browser's own profile into the run's records")
        }
        Step::SetCookie { .. } | Step::LoadCookies { .. } => {
            Some("would write into the cookies of the browser's own profile")
        }
        Step::ClearCookies { .. } => {
            Some("would sign the browser's own profile out of every site it is signed in to")
        }
        Step::StorageRead { .. } => {
            Some("would copy the site's stored sign-in data into the run's records")
        }
        Step::Http { .. } | Step::Fetch { .. } => Some(
            "is sent by webprobe with the browser's cookies, so the site would see one sign-in \
             from two clients",
        ),
        Step::Download { .. } => {
            Some("would change where the browser saves every download of its profile")
        }
        // A tab opened this way names no opener, so nothing tells it from
        // one the person opened.
        Step::Click {
            button, modifiers, ..
        } if !modifiers.is_empty() || matches!(button, Button::Middle) => Some(
            "with a modifier or the middle button can open a tab that webprobe cannot tell from \
             the person's own, and so could not close",
        ),
        Step::Press { keys, .. }
            if keys
                .iter()
                .any(|key| key.ends_with("+Enter") || key.ends_with("+Space")) =>
        {
            Some(
                "with a modifier on Enter or Space can open a tab that webprobe cannot tell \
                 from the person's own, and so could not close",
            )
        }
        Step::Popup { .. } => Some("would hold every new tab of the browser as it opens"),
        Step::Lighthouse { .. } => {
            Some("runs in a browser of its own, which --attach does not have")
        }
        Step::Context {
            identity: Some(_), ..
        } => Some(
            "declares an `identity`, which the workers its site shares with the browser's own \
             tabs would take on",
        ),
        Step::Eval { script, .. } => reads_cookies(script),
        Step::InitScript {
            script: Some(script),
            ..
        } => reads_cookies(script),
        _ => None,
    }
}

/// A script that names the page's cookies. Not a sandbox: a script that
/// spells them another way is not caught.
fn reads_cookies(script: &str) -> Option<&'static str> {
    (script.contains("document.cookie") || script.contains("cookieStore"))
        .then_some("names the page's cookies, whose values stay out of the run's records")
}
