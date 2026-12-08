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
        host_files: &host_files,
        secret_set,
        env_or_provider: reads_env_or_provider(&accepted.program.body),
        browser_overridden: resolved.source == Source::Override,
        host_mapped: !policy.host_map.is_empty() || !policy.tls_hosts.is_empty(),
        profile_reused: accepted.program.process.persistent_profile.is_some(),
        not_clean: false,
    })
}

/// Whether any step reads an environment variable or calls a provider:
/// an input that is secret or not in the key's preimage.
pub(crate) fn reads_env_or_provider(steps: &[Step]) -> bool {
    steps.iter().any(|step| {
        matches!(step, Step::Env { .. } | Step::Provider { .. })
            || crate::exec::children_of(step).is_some_and(reads_env_or_provider)
            || matches!(
                step,
                Step::If { then, otherwise, .. }
                    if reads_env_or_provider(then) || reads_env_or_provider(otherwise)
            )
    })
}
