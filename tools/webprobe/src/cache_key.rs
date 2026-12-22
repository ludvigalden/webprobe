//! The facts a run's `cache_key` is derived from, gathered from the
//! accepted document and the resolved browser. The key itself, and
//! every rule that withholds it, live in the report crate.

use webprobe_plan::Step;
use webprobe_report::{BrowserPin, CacheKeyInput};

use crate::Accepted;
use crate::browsers::resolve::{Resolved, Source};
use crate::run::RunPolicy;

/// The key of one `run`, or `None` where none exists.
pub(crate) fn for_run(
    accepted: &Accepted,
    policy: &RunPolicy,
    resolved: &Resolved,
) -> Option<String> {
    let secret_set = policy.sets.iter().any(|(name, _)| {
        accepted
            .program
            .params
            .iter()
            .any(|param| &param.name == name && param.secret)
    });
    let pin = resolved.pin();
    let class = resolved.class.spelling();
    let browser = pin.map(|(engine, version, variant)| BrowserPin {
        class,
        engine,
        version,
        variant,
    });
    let host_files: Vec<(String, String)> = accepted
        .hosts
        .reads()
        .flat_map(|read| &read.files)
        .map(|file| (file.path.clone(), file.sha256.clone()))
        .collect();
    webprobe_report::cache_key(&CacheKeyInput {
        webprobe_version: crate::PRESENTED_VERSION,
        document_sha256: &accepted.digest,
        schema: &crate::session::schema_digest(),
        browser,
        sets: &policy.sets,
        headers: &[],
        host_files: &host_files,
        secret_set,
        env_or_provider: reads_env_or_provider(&accepted.program.body),
        browser_overridden: matches!(resolved.source, Source::Override | Source::Attached),
        host_mapped: !policy.host_map.is_empty() || !policy.tls_hosts.is_empty(),
        profile_reused: accepted.program.process.persistent_profile.is_some(),
        not_clean: false,
        imports: accepted.imports.as_deref().unwrap_or(&[]),
        // A fragment that cannot be read again is a fact the key lacks.
        served: !accepted.program.serves.is_empty() || accepted.imports.is_none(),
        init_sha256: None,
    })
}

/// Each imported fragment as its path under the document root and the
/// digest of its bytes, or `None` when one cannot be read.
pub(crate) fn import_digests(
    paths: &[String],
    root: &std::path::Path,
) -> Option<Vec<(String, String)>> {
    let root = root.canonicalize().ok()?;
    paths
        .iter()
        .map(|path| {
            let given = std::path::Path::new(path);
            let full = if given.is_absolute() {
                given.to_path_buf()
            } else {
                root.join(given)
            };
            let real = full.canonicalize().ok()?;
            let bytes = std::fs::read(&real).ok()?;
            let relative = real
                .strip_prefix(&root)
                .ok()?
                .to_string_lossy()
                .into_owned();
            Some((relative, crate::input::sha256(&bytes)))
        })
        .collect()
}

/// What a session `run` command's key is derived from.
pub(crate) struct CommandFacts<'a> {
    pub(crate) program: &'a webprobe_plan::Program,
    pub(crate) digest: &'a str,
    pub(crate) hosts: &'a webprobe_vet::host::HostReads,
    /// The command's own non-secret `set` pairs.
    pub(crate) sets: &'a [(String, String)],
    /// The command's own request headers; a secret one sets `secret_set`.
    pub(crate) headers: &'a [(String, String)],
    pub(crate) secret_set: bool,
    /// The browser's class, engine, version and variant, where known.
    pub(crate) browser: Option<&'a (String, String, String, Option<String>)>,
    pub(crate) browser_overridden: bool,
    /// The session serves directories: their origins carry ports no
    /// other session shares.
    pub(crate) served: bool,
    /// The segment's imported fragments, as for a run.
    pub(crate) imports: Option<&'a [(String, String)]>,
    /// The digest of the session's result-affecting `init` fields.
    pub(crate) init_sha256: &'a str,
    /// An `op`, or a command past the first: not clean state.
    pub(crate) not_clean: bool,
}

/// The key of one session `run` command, or `None` where none exists.
pub(crate) fn for_command(facts: &CommandFacts<'_>) -> Option<String> {
    let host_files: Vec<(String, String)> = facts
        .hosts
        .reads()
        .flat_map(|read| &read.files)
        .map(|file| (file.path.clone(), file.sha256.clone()))
        .collect();
    webprobe_report::cache_key(&CacheKeyInput {
        webprobe_version: crate::PRESENTED_VERSION,
        document_sha256: facts.digest,
        schema: &crate::session::schema_digest(),
        browser: facts
            .browser
            .map(|(class, engine, version, variant)| BrowserPin {
                class,
                engine,
                version,
                variant: variant.as_deref(),
            }),
        sets: facts.sets,
        headers: facts.headers,
        host_files: &host_files,
        secret_set: facts.secret_set,
        env_or_provider: reads_env_or_provider(&facts.program.body),
        browser_overridden: facts.browser_overridden,
        host_mapped: false,
        profile_reused: facts.program.process.persistent_profile.is_some(),
        not_clean: facts.not_clean,
        imports: facts.imports.unwrap_or(&[]),
        served: facts.served || !facts.program.serves.is_empty() || facts.imports.is_none(),
        init_sha256: Some(facts.init_sha256),
    })
}

/// Whether any step reads an environment variable, names a secret by
/// reference or calls a provider: an input that is secret or not in
/// the key's preimage.
pub(crate) fn reads_env_or_provider(steps: &[Step]) -> bool {
    steps.iter().any(|step| {
        matches!(
            step,
            Step::Env { .. } | Step::Secret { .. } | Step::Provider { .. }
        ) || crate::exec::children_of(step).is_some_and(reads_env_or_provider)
            || matches!(
                step,
                Step::If { then, otherwise, .. }
                    if reads_env_or_provider(then) || reads_env_or_provider(otherwise)
            )
    })
}
