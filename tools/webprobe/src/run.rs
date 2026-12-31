//! The `run` verb: vet, resolve the class's one binary, lease under the
//! run id, launch the binary once in the grant's scope, and stop. No
//! driver exists yet, so a run that gets this far exits 4 by name.

use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use webprobe_lease::{
    Class, LearnKey, LeaseRequest, Outcome, Probes, Refused, Request, Source, Ulid,
};
use webprobe_report::{Code, Event, Exit, RunTree};

use crate::browsers::resolve::{self, Overrides};
use crate::interrupt::{self, Run, Shared};
use crate::lease::{self, Holding, Sampler, Slot};
use crate::{Accepted, Failure, Output, Terminal, Vetted};

/// The longest wait `--lease-timeout` accepts: a day.
pub(crate) const LEASE_TIMEOUT_MAX_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Args)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    output: Output,
    /// How long to wait in the queue for a lease: a positive whole
    /// number with a unit, `ms`, `s` or `m`
    #[arg(long, value_name = "DURATION", value_parser = timeout_of, default_value = "10m")]
    lease_timeout: u64,
    /// Launch this chromium for `class full` instead of the managed
    /// install; an absolute path, never inside a shared browser cache.
    /// Defaults to `WEBPROBE_BROWSER_PATH`
    #[arg(long, value_name = "PATH")]
    browser_path: Option<PathBuf>,
    /// Launch this lightpanda for `class light` instead of the managed
    /// install; an absolute path. Defaults to `WEBPROBE_LIGHT_BINARY`
    #[arg(long, value_name = "PATH")]
    light_binary: Option<PathBuf>,
    /// The class the command line declares: it raises a light document
    /// to full, and a value that would lower a declared class is a
    /// refusal
    #[arg(long, value_name = "CLASS", value_parser = class_of)]
    class: Option<webprobe_plan::Class>,
    /// Which chromium build `class full` runs: `full` (the default) or
    /// `headless-shell`, never chosen automatically. A document needing
    /// `extension`, `client-cert` or `persistent-profile` refuses under
    /// the shell. Default `WEBPROBE_VARIANT`
    #[arg(long, value_name = "VARIANT", value_parser = crate::browsers::variant_of)]
    variant: Option<crate::browsers::Variant>,
    /// Bind one document `param`, for example `--set base=https://…`;
    /// repeatable, last wins
    #[arg(long = "set", value_name = "NAME=VALUE", value_parser = set_of)]
    sets: Vec<(String, String)>,
    /// Bind one document `param` from an environment variable read once
    /// at startup, for example `--set-env token=API_TOKEN`; repeatable,
    /// last wins. Unlike `--set` the value is never on the command
    /// line, where other local users can read it; an unset variable is
    /// a usage error naming the variable, and the same `param` named by
    /// `--set` too is one
    #[arg(long = "set-env", value_name = "NAME=VAR", value_parser = set_env_of)]
    set_envs: Vec<(String, String)>,
    /// The provider manifest the document's `provider` steps serve,
    /// overriding `$WEBPROBE_PROVIDERS` and the document root's own
    /// `webprobe-providers.kdl`
    #[arg(long, value_name = "FILE")]
    providers: Option<PathBuf>,
    /// Stop at the first non-passing matrix cell instead of running
    /// every cell; the cells left unrun are declared elisions
    #[arg(long)]
    bail: bool,
    /// Resolve one exact hostname to an IPv4 loopback address inside
    /// the browser, and send its connections to PORT when one is given,
    /// for example `--map-host app.example.test=127.0.0.1:8080`;
    /// repeatable, each hostname once. Never a pattern and never a
    /// non-loopback address; chromium only. Nothing on the host changes
    #[arg(
        long = "map-host",
        value_name = "HOST=ADDRESS[:PORT]",
        value_parser = webprobe_driver::HostRule::parse
    )]
    host_map: Vec<webprobe_driver::HostRule>,
    /// Reach HOST over https through a TLS front webprobe runs for this
    /// run alone: HOST's `--map-host` rule names the plain-HTTP
    /// upstream on loopback and its port, and the browser trusts the
    /// front's per-run certificate by its key, never a trust store;
    /// repeatable, each hostname once
    #[arg(long = "tls-host", value_name = "HOST")]
    tls_hosts: Vec<String>,
    /// Work in the chromium already running at this loopback debugging
    /// address, for example `127.0.0.1:9222`, instead of starting one:
    /// in tabs of its own, with that browser's sign-ins, closing only
    /// what it opened. Never a hostname, never a default, and only with
    /// `WEBPROBE_ALLOW_ATTACH=1` in the environment
    #[arg(long, value_name = "ADDRESS:PORT", value_parser = crate::attach::endpoint_of)]
    attach: Option<webprobe_driver::attach::Endpoint>,
    #[command(flatten)]
    solver: crate::solver::SolverArgs,
}

/// One `--class` spelling: the two classes there are.
fn class_of(word: &str) -> Result<webprobe_plan::Class, String> {
    match word {
        "light" => Ok(webprobe_plan::Class::Light),
        "full" => Ok(webprobe_plan::Class::Full),
        other => Err(format!(
            "invalid value `{other}`: expected `light` or `full`"
        )),
    }
}

/// The chromium variant, the `--variant` flag before the
/// `WEBPROBE_VARIANT` environment value; absent when neither is given.
/// An unusable environment value is usage, never ignored.
pub(crate) fn variant_flag_or_env(
    flag: Option<crate::browsers::Variant>,
) -> Result<Option<crate::browsers::Variant>, String> {
    if let Some(variant) = flag {
        return Ok(Some(variant));
    }
    match std::env::var(resolve::VARIANT_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{} is not valid Unicode: expected full or headless-shell",
            resolve::VARIANT_ENV
        )),
        Ok(value) => crate::browsers::variant_of(&value)
            .map(Some)
            .map_err(|why| format!("{}: {why}", resolve::VARIANT_ENV)),
    }
}

/// One `--set NAME=VALUE` spelling: the name is a variable name and
/// the value is everything after the first `=`.
fn set_of(word: &str) -> Result<(String, String), String> {
    let Some(at) = word.find('=') else {
        return Err(format!("invalid value `{word}`: expected NAME=VALUE"));
    };
    let (name, value) = word.split_at(at);
    let value = &value[1..];
    let valid = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    if !valid(name) {
        return Err(format!(
            "invalid value `{word}`: {name:?} is not a variable name"
        ));
    }
    Ok((name.to_owned(), value.to_owned()))
}

/// One `--set-env NAME=VAR` spelling: a variable name and the name of
/// the environment variable that holds its value.
fn set_env_of(word: &str) -> Result<(String, String), String> {
    let (name, var) = set_of(word)?;
    let valid = !var.is_empty()
        && !var.starts_with(|c: char| c.is_ascii_digit())
        && var
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !valid {
        return Err(format!(
            "invalid value `{word}`: {var:?} is not an environment variable name"
        ));
    }
    Ok((name, var))
}

/// The `--set-env` bindings read from the environment, once; the
/// caller appends them to the `--set` pairs. An unset variable and a
/// `param` bound by both flags are refusals that name the variable and
/// the `param`, never a value.
fn env_sets(
    sets: &[(String, String)],
    set_envs: &[(String, String)],
    read: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>, String> {
    let mut bound: Vec<(String, String)> = Vec::new();
    for (name, var) in set_envs {
        if sets.iter().any(|(set, _)| set == name) {
            return Err(format!(
                "--set and --set-env both bind {name}; name one source"
            ));
        }
        let Some(value) = read(var) else {
            return Err(format!(
                "--set-env {name}={var}: environment variable {var} is not set"
            ));
        };
        bound.retain(|(set, _)| set != name);
        bound.push((name.clone(), value));
    }
    Ok(bound)
}

/// How the caller shaped the run beyond the document: its `--set`
/// bindings, whether `--bail` stops a matrix at its first non-passing
/// cell, the `--map-host` rules the browser resolves under, and the
/// `--tls-host` names the run's TLS front serves.
pub(crate) struct RunPolicy {
    pub(crate) sets: Vec<(String, String)>,
    /// The names in `sets` that came from `--set-env`, for messages.
    pub(crate) from_env: Vec<String>,
    pub(crate) bail: bool,
    pub(crate) host_map: Vec<webprobe_driver::HostRule>,
    pub(crate) tls_hosts: Vec<String>,
    /// The solving step the launched browser is given: `None` when
    /// automation is declared.
    pub(crate) solver: Option<webprobe_driver::SolverLaunch>,
    /// The running browser the run works in, when the caller named one.
    pub(crate) attach: Option<webprobe_driver::attach::Endpoint>,
}

/// The `--map-host` rules as a set: each hostname once, and only
/// under chromium, the one engine that takes resolver rules; and the
/// `--tls-host` names against them: each once, each mapped with a
/// port.
fn host_map_usage(
    rules: &[webprobe_driver::HostRule],
    tls_hosts: &[String],
    engine: crate::browsers::Engine,
) -> Result<(), String> {
    webprobe_driver::hostmap::distinct(rules).map_err(|why| format!("--map-host: {why}"))?;
    webprobe_driver::tlsfront::check(rules, tls_hosts)
        .map_err(|why| format!("--tls-host: {why}"))?;
    if !rules.is_empty() && engine != crate::browsers::Engine::Chromium {
        return Err(format!(
            "--map-host maps hostnames inside chromium, so it cannot combine with --engine {}, \
             whose browser takes no resolver rules",
            engine.spelling()
        ));
    }
    Ok(())
}

/// A `--lease-timeout` spelling in milliseconds.
fn timeout_of(word: &str) -> Result<u64, String> {
    let split = word
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(word.len());
    let (digits, unit) = word.split_at(split);
    let scale = match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        _ => {
            return Err(format!(
                "invalid value `{word}`: expected a number and ms, s or m"
            ));
        }
    };
    let ms = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|ms| (1..=LEASE_TIMEOUT_MAX_MS).contains(ms));
    ms.ok_or_else(|| format!("invalid value `{word}`: expected more than zero and at most 24h"))
}

/// Run one document up to the launch seam. The verdict is recorded
/// before the terminal is written, as for `vet`.
pub(crate) fn run(args: RunArgs, shared: &Shared) -> Exit {
    let Some((root, level)) = crate::output_usage("run", &args.output, shared) else {
        return Exit::Usage;
    };
    let variant = match variant_flag_or_env(args.variant) {
        Ok(variant) => variant,
        Err(message) => {
            crate::decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    let engine = match crate::engine_flag_or_env(args.output.engine) {
        Ok(engine) => engine,
        Err(message) => {
            crate::decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    // The hostname rules are judged as a set before stdin is read:
    // a hostname mapped twice, or rules an engine cannot take, are
    // command-line misuse whatever the document holds.
    if let Err(message) = host_map_usage(&args.host_map, &args.tls_hosts, engine) {
        crate::decide_usage(shared, &message);
        eprintln!("webprobe: {message}");
        return Exit::Usage;
    }
    if args.attach.is_some()
        && let Err(message) = crate::attach::beside(&[
            ("--browser-path", args.browser_path.is_some()),
            ("--light-binary", args.light_binary.is_some()),
            ("--variant", args.variant.is_some()),
            ("--engine", engine != crate::browsers::Engine::Chromium),
            ("--map-host", !args.host_map.is_empty()),
            ("--tls-host", !args.tls_hosts.is_empty()),
        ])
        .and_then(|()| crate::attach::permitted())
    {
        crate::decide_usage(shared, &message);
        eprintln!("webprobe: {message}");
        return Exit::Usage;
    }
    let overrides = Overrides {
        browser_path: args.browser_path,
        light_binary: args.light_binary,
        variant,
        engine,
    };
    // `--set-env` values are read once, here, before stdin; the browser
    // and every child are launched with a cleared environment, so the
    // variable reaches nothing but this process.
    let from_env: Vec<String> = args.set_envs.iter().map(|(name, _)| name.clone()).collect();
    let all_sets = match env_sets(&args.sets, &args.set_envs, |var| std::env::var(var).ok()) {
        Ok(bound) => {
            let mut all = args.sets.clone();
            all.extend(bound);
            all
        }
        Err(message) => {
            crate::decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    // The key is read once, here, and bound as a secret of the run;
    // like `--set-env` values it reaches nothing but this
    // process and the step it drives.
    let key = match args.solver.key(shared) {
        Ok(key) => key,
        Err(message) => {
            crate::decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    // Nothing solves a challenge in a person's own browser.
    let solver = args.solver.step(key).filter(|_| args.attach.is_none());
    // The terminal is built once the key is bound, so its redaction
    // knows every secret of the run.
    let mut emitter = crate::terminal(
        &args.output,
        level,
        &interrupt::lock(shared).secrets.clone(),
    );
    // An engine under a light class is refused by the plan's engine
    // pass inside vet, one named refusal whatever made the class light.
    let mut inuse = None;
    let outcome =
        match crate::vet_document(root, shared, args.class, args.providers, engine, &all_sets) {
            Err(failure) => Err(failure),
            Ok((vetted, None)) => Ok(vetted),
            Ok((vetted, Some(accepted))) => {
                let events = vetted.events;
                {
                    let mut run = interrupt::lock(shared);
                    if let Some(recorder) = run.recorder.as_mut() {
                        for event in &events {
                            let _ = recorder.emit(event.clone());
                        }
                    }
                    run.pending.extend(events);
                }
                let policy = RunPolicy {
                    sets: all_sets.clone(),
                    from_env: from_env.clone(),
                    bail: args.bail,
                    host_map: args.host_map.clone(),
                    tls_hosts: args.tls_hosts.clone(),
                    solver: solver.clone(),
                    attach: args.attach,
                };
                launched(
                    &accepted,
                    &overrides,
                    args.lease_timeout,
                    &policy,
                    &mut inuse,
                    shared,
                    &mut emitter,
                )
            }
        };
    let (events, mut said) = crate::decide(outcome, shared);
    drop(inuse);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }
    let pending = std::mem::take(&mut interrupt::lock(shared).pending);
    let mut all = pending;
    all.extend(events);
    crate::deliver(emitter, all, said, shared)
}

/// Resolve, lease, launch once under the grant, execute the program
/// and return the run's verdict. An unresolvable binary is refused
/// before the queue, so no grant is held for a run that cannot launch.
fn launched(
    accepted: &Accepted,
    overrides: &Overrides,
    wait_timeout_ms: u64,
    policy: &RunPolicy,
    inuse: &mut Option<resolve::InUse>,
    shared: &Shared,
    emitter: &mut Terminal,
) -> Result<Vetted, Failure> {
    // Before resolution and the queue: a `--set` naming no document
    // param is command-line misuse, whatever the document holds.
    let flag = |name: &String| {
        if policy.from_env.contains(name) {
            "--set-env"
        } else {
            "--set"
        }
    };
    for (name, value) in &policy.sets {
        let flag = flag(name);
        let Some(param) = accepted
            .program
            .params
            .iter()
            .find(|param| &param.name == name)
        else {
            return Err(Failure::usage(format!(
                "{flag} {name} names no `param` of the document"
            )));
        };
        // A secret too short to keep secret is refused here, before
        // anything is leased; the message names its length only.
        if param.secret && value.len() < webprobe_report::SECRET_FLOOR {
            return Err(Failure::usage(format!(
                "{flag} {name} binds a secret of {} bytes; a secret needs at least {}",
                value.len(),
                webprobe_report::SECRET_FLOOR
            )));
        }
    }
    // A proxy credential is a secret `param` the caller sets as
    // `user:password`; one unset or malformed is refused here, before
    // anything is leased, naming the param and never its value.
    if let Some(name) = accepted
        .program
        .process
        .proxy
        .as_ref()
        .and_then(|proxy| proxy.credentials.as_ref())
    {
        let value = policy
            .sets
            .iter()
            .find(|(set, _)| set == name)
            .map(|(_, value)| value.as_str());
        if value
            .and_then(webprobe_driver::ProxyCredentials::parse)
            .is_none()
        {
            return Err(Failure::usage(format!(
                "the proxy's credentials param `{name}` needs a value of the form user:password, \
                 for example from `--set-env {name}=VAR`"
            )));
        }
    }
    // The headless-shell variant is an explicit choice about which
    // chromium build runs: it cannot name a light document's binary,
    // and it cannot stand beside an override that names one directly.
    if overrides.variant == Some(crate::browsers::Variant::HeadlessShell) {
        if accepted.class == Class::Light {
            return Err(Failure::usage(
                "--variant headless-shell names a chromium build, but the document runs on \
                 class light; nothing is launched"
                    .to_owned(),
            ));
        }
        if resolve::given(Class::Full, overrides).is_some() {
            return Err(Failure::usage(
                "--variant headless-shell selects a pinned build, so it cannot combine \
                 with --browser-path; name one binary, not both"
                    .to_owned(),
            ));
        }
    }
    // An engine beside the class is the same shape of choice: it
    // selects the engine kind's pinned build, never an override,
    // and never a chromium variant spelling.
    if overrides.engine != crate::browsers::Engine::Chromium {
        if resolve::given(Class::Full, overrides).is_some() {
            return Err(Failure::usage(format!(
                "--engine {} selects a pinned build, so it cannot combine with \
                 --browser-path; name one binary, not both",
                overrides.engine.spelling()
            )));
        }
        if overrides.variant.is_some() {
            return Err(Failure::usage(format!(
                "--engine {} names an engine build, so it cannot combine with --variant, which \
                 names a chromium one",
                overrides.engine.spelling()
            )));
        }
    }
    // An attached browser is somebody's: what the document would do
    // beyond its own tabs there is refused before the queue.
    if policy.attach.is_some() {
        if accepted.class == Class::Light {
            return Err(Failure::usage(
                "--attach works in a running chromium, but the document runs on class light; \
                 declare `class full` or pass --class full"
                    .to_owned(),
            ));
        }
        let refused = crate::attach::refusals(&accepted.program, &|site| {
            format!("{}:{}", site.line, site.column)
        });
        if !refused.is_empty() {
            return Err(Failure::usage(format!(
                "--attach refuses the document, and nothing is attached: {}",
                refused.join("; ")
            )));
        }
    }
    // Hostname rules reach chromium's resolver and the `http` step's
    // alone: the light backend takes none, and a `lighthouse` step's
    // own browser is outside the launch they configure, so a run that
    // would reach a mapped name around them never starts.
    if !policy.host_map.is_empty() {
        if accepted.class == Class::Light {
            return Err(Failure::usage(
                "--map-host maps hostnames inside chromium, but the document runs on class \
                 light, whose browser takes no resolver rules; nothing is launched"
                    .to_owned(),
            ));
        }
        if let Some(site) = crate::exec::lighthouse_sites(&accepted.program.body).first() {
            return Err(Failure::usage(format!(
                "--map-host cannot reach the browser the `lighthouse` step at {}:{}:{} runs \
                 itself, so a mapped hostname would resolve outside the mapping there; nothing \
                 is launched",
                site.path, site.line, site.column
            )));
        }
        let records = policy
            .host_map
            .iter()
            .map(webprobe_driver::HostRule::record)
            .collect();
        record(shared, |provenance| provenance.set_host_map(records))?;
    }
    // What the document declared the browser is and where it goes
    // through, recorded before anything launches so the record stands
    // for a run that never reaches its first step.
    let identities: Vec<serde_json::Value> = accepted
        .program
        .identities()
        .into_iter()
        .map(|(context, identity)| {
            serde_json::json!({
                "context": context,
                "user_agent": identity.user_agent,
                "accept_language": identity.accept_language,
            })
        })
        .collect();
    let proxy = accepted.program.process.proxy.as_ref().map(|proxy| {
        serde_json::json!({
            "url": proxy.url,
            "bypass": proxy.bypass,
            "authenticated": proxy.credentials.is_some(),
        })
    });
    if !identities.is_empty() || proxy.is_some() {
        record(shared, |provenance| {
            if !identities.is_empty() {
                provenance.set_identity(identities);
            }
            if let Some(proxy) = proxy {
                provenance.set_proxy(proxy);
            }
        })?;
    }
    let resolved = if policy.attach.is_some() {
        resolve::Resolved::attached()
    } else {
        let (resolved, lock) =
            crate::browsers::resolve_installing(accepted.class, overrides, shared)?;
        *inuse = lock;
        resolved
    };
    let key = crate::cache_key::for_run(accepted, policy, &resolved);
    record(shared, |provenance| {
        provenance.set_browser(resolved.record());
        provenance.set_cache_key(key.as_deref());
    })?;
    // Before the queue, like resolution: a run that cannot get its
    // policy holds no grant. Root callers get the rung-1 realization
    // and the install lock it holds for the run; a caller that is not
    // root is refused by name inside it.
    let mut realized = None;
    let forced = match &accepted.program.process.extension {
        Some(webprobe_plan::ExtensionMode::Forced(record)) => Some(record.clone()),
        _ => None,
    };
    if (accepted.client_cert || forced.is_some()) && accepted.class != Class::Light {
        if accepted.client_cert && resolved.is_headless_shell() {
            return Err(Failure::coded(
                Code::BinaryLacksClientCert,
                format!(
                    "{} is a headless-shell build, which the client-certificate policy leg \
                     does not run on; nothing is launched",
                    resolved.path.display()
                ),
            ));
        }
        if forced.is_some() {
            if resolved.is_headless_shell() {
                return Err(Failure::coded(
                    Code::BinaryLacksExtensions,
                    format!(
                        "{} is a headless-shell build, which loads no extensions, so the \
                         document's `force-extension` cannot run; nothing is launched",
                        resolved.path.display()
                    ),
                ));
            }
            if resolved.version_dir.is_none() {
                return Err(Failure::coded(
                    Code::PolicyWriteRefused,
                    format!(
                        "a forced extension needs a managed install to hold its per-run policy; \
                         {}, so nothing is launched",
                        crate::browsers::realize::not_managed(&resolved)
                    ),
                ));
            }
        }
        realized = Some(crate::browsers::realize::prepare(
            &resolved,
            accepted.tree.id(),
            shared,
            &accepted.program.process.client_certs,
            forced.as_ref(),
            &accepted.root,
        )?);
    }
    preflight(&resolved, accepted)?;
    let mut flush_events = |events: Vec<Event>| {
        let mut delivered = true;
        for event in events {
            delivered &= emitter.emit(event).is_ok();
        }
        if !delivered {
            lease::fault(
                &mut interrupt::lock(shared),
                Failure::infra("output: an event never reached the terminal".to_owned()),
            );
        }
    };
    leased(
        &LeaseStart::of(accepted),
        wait_timeout_ms,
        shared,
        &mut flush_events,
    )?;
    // The document's own whole-run bound, armed once the lease is
    // granted: the queue wait is excluded, and from first execution to
    // exit the watcher only flags and trips the cancel cell, the
    // boundaries judge it.
    if let Some(ms) = accepted.run_timeout_ms {
        let budget = Duration::from_millis(ms);
        let at = std::time::Instant::now() + budget;
        interrupt::lock(shared).run_deadline_at = Some(at);
        let watched = std::sync::Arc::clone(shared);
        let _ = std::thread::Builder::new()
            .name("webprobe-run-deadline".to_owned())
            .spawn(move || {
                std::thread::sleep(budget);
                let mut run = crate::interrupt::lock(&watched);
                run.run_deadline = true;
                run.cancel.trip(webprobe_driver::CancelState::Deadline);
            });
    }
    let vetted = crate::launch::drive(
        &resolved,
        accepted,
        policy,
        shared,
        emitter,
        realized.as_ref(),
    )?;
    // The bound covers the run from its grant, past the last step: a
    // walk that finished but overran its declared budget is no pass.
    if interrupt::lock(shared).run_deadline {
        return Err(Failure::run_timeout());
    }
    Ok(vetted)
}

/// What the document's process options demand of the resolved binary
/// and the reused profile it names, checked before the queue so no
/// grant is held for a run that cannot launch as written.
fn preflight(resolved: &resolve::Resolved, accepted: &Accepted) -> Result<(), Failure> {
    let process = &accepted.program.process;
    if process.extension.is_some() && resolved.is_headless_shell() {
        return Err(Failure::coded(
            Code::BinaryLacksExtensions,
            format!(
                "{} is a headless-shell build, which loads no extensions, so the document's \
                 `extension` cannot run; nothing is launched",
                resolved.path.display()
            ),
        ));
    }
    let Some(spelled) = &process.persistent_profile else {
        return Ok(());
    };
    if resolved.is_headless_shell() {
        return Err(Failure::coded(
            Code::BinaryLacksPersistentProfile,
            format!(
                "{} is a headless-shell build, which runs no persistent profile, so the \
                 document's `persistent-profile` cannot run; nothing is launched",
                resolved.path.display()
            ),
        ));
    }
    let profile = accepted.root.join(spelled);
    let Some(version) = resolved.version() else {
        return Ok(());
    };
    match profile_version(&profile) {
        Ok(Some(written)) if newer(&written, version) => Err(Failure::coded(
            Code::ProfileVersionNewer,
            format!(
                "{} was written by {} but this run would use {}, and a newer browser's profile \
                 is never opened by an older one; nothing is launched",
                profile.display(),
                written,
                version
            ),
        )),
        Ok(_) => Ok(()),
        Err(why) => Err(Failure::coded(Code::ProfileVersionNewer, why)),
    }
}

/// The browser version the reused profile's `Local State` records as
/// having written it, from the marker webprobe keeps there. `Ok(None)`
/// when no marker stands; a marker that cannot be read or parsed is an
/// error, never a silent pass.
fn profile_version(profile: &std::path::Path) -> Result<Option<String>, String> {
    let path = profile.join("Local State");
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    match value.get("webprobe").and_then(|mark| mark.get("chromium")) {
        None => Ok(None),
        Some(serde_json::Value::String(version)) => Ok(Some(version.clone())),
        Some(_) => Err(format!(
            "{} holds a webprobe marker that names no version",
            path.display()
        )),
    }
}

/// Whether `written` is a newer dotted version than `running`.
fn newer(written: &str, running: &str) -> bool {
    let part = |version: &str| {
        version
            .split('.')
            .map(|piece| piece.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    let (written, running) = (part(written), part(running));
    for (left, right) in written.iter().zip(running.iter()) {
        if left != right {
            return left > right;
        }
    }
    written.len() > running.len() && written[running.len()..].iter().any(|piece| *piece > 0)
}

/// Amend the run record with the launch and write it.
pub(crate) fn record_launch(shared: &Shared, launch: serde_json::Value) -> Result<(), Failure> {
    record(shared, |provenance| provenance.set_launch(launch))
}

/// Amend the run record and write it.
pub(crate) fn record(
    shared: &Shared,
    amend: impl FnOnce(&mut crate::input::Provenance),
) -> Result<(), Failure> {
    let mut run = interrupt::lock(shared);
    let Run {
        provenance: Some(provenance),
        tree: Some(tree),
        ..
    } = &mut *run
    else {
        return Ok(());
    };
    amend(provenance);
    crate::write_record(tree, provenance)
}

/// What a verb asks the ledger for: the run a document vetted, or the
/// session an `init` fixed. The label peers see in the queue rides
/// beside it.
pub(crate) struct LeaseStart {
    pub(crate) class: Class,
    pub(crate) declared: webprobe_lease::Declared,
    /// The input digest the learned record keys on.
    pub(crate) digest: String,
    pub(crate) tree: RunTree,
    /// The verb's label in the ledger, `run` or `session`.
    pub(crate) verb: &'static str,
    /// The ticket's purpose string; a digest prefix for a run, the
    /// session's label when one was given.
    pub(crate) purpose: String,
}

impl LeaseStart {
    pub(crate) fn of(accepted: &crate::Accepted) -> Self {
        Self {
            class: accepted.class,
            declared: accepted.declared,
            digest: accepted.digest.clone(),
            tree: accepted.tree.clone(),
            verb: "run",
            purpose: accepted.digest[..12].to_owned(),
        }
    }
}

/// Lease the reservation and attach its scope. The lease sits in the
/// run's slot from the moment it exists, so every exit path, a signal
/// and a panic release it. Returns at the seam. The `drain` callback
/// takes the queue and lease events as they land, so each verb writes
/// them where its own output goes.
pub(crate) fn leased(
    start: &LeaseStart,
    wait_timeout_ms: u64,
    shared: &Shared,
    drain: &mut dyn FnMut(Vec<Event>),
) -> Result<(), Failure> {
    let ledger = lease::ledger().map_err(lease::lease_failure)?;
    let source = Source::host();
    // Fenced and bounded, outside the run lock like the id mint.
    let parent = ledger.parent_slice(&source).map_err(lease::lease_failure)?;
    let key = LearnKey::new(&start.digest, start.class)
        .ok_or_else(|| Failure::infra("run: the input digest is not a learn key".to_owned()))?;
    let reservation = ledger
        .reservation(&source, &key, start.declared)
        .map_err(lease::lease_failure)?;
    let metered = webprobe_report::MeterReservation::new(
        reservation.mem_mib,
        reservation.millicores,
        crate::meters::origin_of(reservation.mem_origin),
        crate::meters::origin_of(reservation.cpu_origin),
    );
    interrupt::lock(shared).meters.reservation = Some(metered);
    let request = Request::new(reservation.mem_mib, reservation.millicores)
        .ok_or_else(|| Failure::infra("run: the reservation is not representable".to_owned()))?;
    let id: Ulid = start
        .tree
        .id()
        .parse()
        .map_err(|why| Failure::infra(format!("run: the run id: {why}")))?;
    let root = start.tree.path().to_string_lossy().into_owned();
    // Peers see the label and a digest prefix, never a path or text.
    let request = LeaseRequest::new(id, start.class, request, start.verb, root)
        .with_purpose(&start.purpose)
        .with_wait_timeout_ms(wait_timeout_ms);
    let probes = Probes::new(source, parent.cpu_stat());
    let requested_at = now()?;

    // The request and every round run under the run lock, so a signal
    // finds either no lease or the whole of it in the slot.
    {
        let mut run = interrupt::lock(shared);
        let mut progress = Vec::new();
        let outcome = ledger.request(request, probes, requested_at, &mut |p| {
            progress.push(p.clone());
        });
        settle(&mut run, outcome, progress, &key, requested_at)?;
    }
    // A grant gets its scope before the terminal is written: a blocked
    // terminal then never holds a grant whose scope is still missing.
    loop {
        let delay = {
            let mut run = interrupt::lock(shared);
            let at = now()?;
            match &mut run.lease {
                Slot::Queued(ticket) => ticket.next_delay_ms(at),
                _ => break,
            }
        };
        // The pending events leave the lock before the drain runs:
        // the drain itself takes the lock for the recorder, and a
        // guard held across it would deadlock the verb.
        let pending = std::mem::take(&mut interrupt::lock(shared).pending);
        drain(pending);
        std::thread::sleep(Duration::from_millis(delay));
        let mut run = interrupt::lock(shared);
        let Slot::Queued(ticket) = std::mem::replace(&mut run.lease, Slot::None) else {
            break;
        };
        let at = now()?;
        let mut progress = Vec::new();
        let outcome = (*ticket).round(at, &mut |p| progress.push(p.clone()));
        settle(&mut run, outcome, progress, &key, requested_at)?;
    }

    {
        let mut run = interrupt::lock(shared);
        let Run {
            lease: Slot::Granted(holding),
            provenance,
            tree,
            ..
        } = &mut *run
        else {
            return Err(Failure::infra("run: the grant left the slot".to_owned()));
        };
        holding
            .grant
            .attach_scope(&parent)
            .map_err(lease::lease_failure)?;
        if let (Some(provenance), Some(tree)) = (provenance.as_mut(), tree.as_ref()) {
            provenance.set_grant(holding.grant.record());
            crate::write_record(tree, provenance)?;
        }
        // The first held-grant round: the holder check and the scope's
        // first CPU sample.
        lease::sample(&mut run);
    }
    // The sampler runs while the grant is held, including while the
    // terminal takes the grant's events.
    let sampler = Sampler::start(shared)?;
    let pending = std::mem::take(&mut interrupt::lock(shared).pending);
    drain(pending);
    let stopped = sampler.stop();
    let fault = interrupt::lock(shared).fault.take();
    stopped?;
    match fault {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// Put a round's outcome into the slot, or end the lease phase by name.
pub(crate) fn settle(
    run: &mut Run,
    outcome: Outcome<'static>,
    progress: Vec<webprobe_lease::Progress>,
    key: &LearnKey,
    requested_at: u64,
) -> Result<(), Failure> {
    lease::record(run, progress);
    let waited = now()?.saturating_sub(requested_at);
    let ended = match outcome {
        Outcome::Queued(ticket) => {
            run.lease = Slot::Queued(Box::new(ticket));
            return Ok(());
        }
        Outcome::Granted(grant) => {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_queue(grant.queued_ms(), "granted");
                provenance.set_grant(grant.record());
            }
            run.queued_ms = grant.queued_ms();
            run.meters.granted_at = Some(std::time::Instant::now());
            run.lease = Slot::Granted(Box::new(Holding::new(grant, key.clone())));
            None
        }
        Outcome::Refused(refused) => {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_queue(waited, "refused");
            }
            Some(match refused {
                Refused::WillNotFit(_) => {
                    let text = refused.to_string();
                    let detail = text
                        .strip_prefix(&format!("{}: ", refused.code()))
                        .unwrap_or(&text)
                        .to_owned();
                    Failure::coded(Code::RequestWillNotFit, detail)
                }
                Refused::Ledger(error) => lease::lease_failure(error),
            })
        }
        Outcome::Timeout(timed_out) => {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_queue(timed_out.waited_ms, "timeout");
            }
            Some(Failure::coded(
                Code::LeaseTimeout,
                format!(
                    "waited {} ms of a {} ms queue timeout",
                    timed_out.waited_ms, timed_out.wait_timeout_ms
                ),
            ))
        }
    };
    if let (Some(tree), Some(provenance)) = (run.tree.as_ref(), run.provenance.as_ref()) {
        crate::write_record(tree, provenance)?;
    }
    match ended {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

fn now() -> Result<u64, Failure> {
    webprobe_lease::now_ms().map_err(lease::lease_failure)
}
