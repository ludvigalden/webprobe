//! `webprobe warm`: have relmap install or serve the pinned build of a
//! class and verify it, so a later run finds it in place. No lease is
//! taken and no browser is launched; the verification is the one a run
//! makes before it launches: the served build is the manifest's pin,
//! and its binary hashes as relmap recorded, or the managed install's
//! record and binary hash agree.

use clap::{Args, ValueEnum};
use webprobe_lease::Class;
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use crate::Failure;
use crate::browsers::resolve::{self, Overrides};
use crate::browsers::served;
use crate::browsers::{self, root};
use crate::interrupt::Shared;
use crate::manifest::Kind;
use crate::prune;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum WarmClass {
    Light,
    Full,
}

#[derive(Args)]
pub(crate) struct WarmArgs {
    /// Warm this class only; both are warmed when it is not given
    #[arg(long, value_enum)]
    class: Option<WarmClass>,
    /// The output encoding; `json` carries each class as
    /// `{class, ready, source, engine, version, cause?}` in `warm`
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

/// One class's outcome.
struct Warmed {
    class: Class,
    engine: &'static str,
    ready: Result<(&'static str, Option<String>), Failure>,
}

impl Warmed {
    fn value(&self) -> Value {
        let mut fields = vec![
            ("class".to_owned(), Value::str(self.class.spelling())),
            ("ready".to_owned(), Value::Bool(self.ready.is_ok())),
        ];
        match &self.ready {
            Ok((source, version)) => {
                fields.push(("source".to_owned(), Value::str(*source)));
                fields.push(("engine".to_owned(), Value::str(self.engine)));
                fields.push(("version".to_owned(), Value::opt_str(version.as_deref())));
            }
            Err(failure) => {
                fields.push(("source".to_owned(), Value::Null));
                fields.push(("engine".to_owned(), Value::str(self.engine)));
                fields.push(("version".to_owned(), Value::Null));
                fields.push(("cause".to_owned(), Value::str(&failure.message)));
            }
        }
        Value::Map(fields)
    }

    fn line(&self) -> String {
        match &self.ready {
            Ok((source, version)) => format!(
                "warm {} ready: {} {} from {source}",
                self.class.spelling(),
                self.engine,
                version.as_deref().unwrap_or("(version unknown)")
            ),
            Err(failure) => format!(
                "warm {} unavailable: {}",
                self.class.spelling(),
                failure.message
            ),
        }
    }
}

pub(crate) fn warm(args: WarmArgs, shared: &Shared) -> Exit {
    let emitter = prune::terminal(args.format);
    let classes: &[Class] = match args.class {
        None => &[Class::Light, Class::Full],
        Some(WarmClass::Light) => &[Class::Light],
        Some(WarmClass::Full) => &[Class::Full],
    };
    // A malformed root override is usage, as for every browsers verb.
    let outcome = root::install_root().map(|_| {
        let warmed: Vec<Warmed> = classes.iter().map(|class| one(*class)).collect();
        let failed: Vec<&Warmed> = warmed.iter().filter(|w| w.ready.is_err()).collect();
        let mut verdict = VerdictRecord::new(if failed.is_empty() {
            Exit::Pass
        } else {
            Exit::Infra
        })
        .with_reason(if failed.is_empty() {
            format!("{} of {} classes ready", warmed.len(), warmed.len())
        } else {
            format!("{} of {} classes unavailable", failed.len(), warmed.len())
        })
        .with_field("verb", Value::str("warm"))
        .with_field(
            "warm",
            Value::List(warmed.iter().map(Warmed::value).collect()),
        );
        if let Some(code) = failed
            .iter()
            .find_map(|w| w.ready.as_ref().err().and_then(|f| f.code))
        {
            verdict = verdict.with_field("code", Value::str(code.spelling()));
        }
        for w in &warmed {
            verdict = verdict.with_line(w.line());
        }
        let mut said = Vec::new();
        for w in &failed {
            if let Err(failure) = &w.ready {
                said.push(failure.message.clone());
            }
        }
        (verdict, said)
    });
    match outcome {
        Err(failure) => prune::finish(emitter, Err(failure), shared),
        Ok((verdict, said)) => {
            for message in &said {
                eprintln!("webprobe: {message}");
            }
            prune::finish(
                emitter,
                Ok(crate::Vetted {
                    events: Vec::new(),
                    verdict,
                }),
                shared,
            )
        }
    }
}

/// Warm one class: an override is the caller's own build and only
/// needs to be usable; else relmap installs or serves the pin and it
/// is checked as a run checks it; else the managed install is checked.
fn one(class: Class) -> Warmed {
    let (kind, engine) = match class {
        Class::Light => (Kind::Lightpanda, "lightpanda"),
        _ => (Kind::Chromium, "chromium"),
    };
    Warmed {
        class,
        engine,
        ready: ready(class, kind),
    }
}

fn ready(class: Class, kind: Kind) -> Result<(&'static str, Option<String>), Failure> {
    let overrides = Overrides {
        browser_path: None,
        light_binary: None,
        variant: None,
        engine: browsers::Engine::Chromium,
    };
    if let Some((given, _)) = resolve::given(class, &overrides) {
        let resolved = resolve::overridden(class, &given)?;
        return Ok((resolved.source.spelling(), None));
    }
    let relmap = served::locate()?;
    if let Some(relmap) = &relmap
        && served::serves(kind)?
    {
        // The only call that may download: relmap installs the build,
        // and the answer is held to the manifest's pin.
        let (resolved, _hold) = resolve::from_relmap(class, kind, relmap)?;
        return Ok((
            resolved.source.spelling(),
            resolved.version().map(str::to_owned),
        ));
    }
    let install = if class == Class::Light {
        "webprobe browsers install --lightpanda"
    } else {
        "webprobe browsers install"
    };
    let (resolved, _inuse) = resolve::managed(class, kind).map_err(|failure| {
        if relmap.is_some() {
            return failure;
        }
        // The managed install is all there is to warm: say that relmap
        // was not there to supply the build, and the remedies.
        Failure::coded(
            failure.code.unwrap_or(match class {
                Class::Light => Code::LightpandaMissing,
                _ => Code::BrowserInstallMissing,
            }),
            format!(
                "relmap is not found ({} unset, no relmap on PATH), so nothing can be served or                  installed, and the managed install fails: {}; install relmap or run `{install}`",
                served::RELMAP_BIN_ENV,
                failure
                    .message
                    .split_once(": ")
                    .map_or(failure.message.as_str(), |(_, rest)| rest),
            ),
        )
    })?;
    Ok((
        resolved.source.spelling(),
        resolved.version().map(str::to_owned),
    ))
}
