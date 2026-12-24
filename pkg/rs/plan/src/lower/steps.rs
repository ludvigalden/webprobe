//! Per-step rules, and the context and page lifecycle.

use std::collections::BTreeSet;

use webprobe_kdl::Item;
use webprobe_kdl::types::{FieldKind, ListField};

use super::{Header, Lowering};
use crate::capability::{Capabilities, Capability};
use crate::locator;
use crate::policy::{EVAL_TIMEOUT_MAX_MS, LOOP_ITERATIONS_MAX};
use crate::refusal::Code;
use crate::template;
use crate::tree::{At, Scalar};

/// Context options configure the context's creation.
const CONTEXT_OPTIONS: &[&str] = &[
    "viewport",
    "emulate",
    "client-cert",
    "ignore-https-errors",
    "extension",
    "force-extension",
    "persistent-profile",
    "service-workers",
    "init-script",
    "identity",
    "proxy",
];

/// Options of the browser process itself: one run, one process.
/// `ignore-https-errors` is one browser-wide certificate posture, so a
/// context that did not opt in must never inherit another's.
const PROCESS_OPTIONS: &[&str] = &[
    "persistent-profile",
    "extension",
    "force-extension",
    "client-cert",
    "ignore-https-errors",
    "proxy",
];

/// What may stand in a matrix with no page around it.
const PAGELESS: &[&str] = &[
    "axis",
    "context",
    "page",
    "matrix",
    "let",
    "set",
    "const-from",
    "read-file",
    "glob",
    "env",
    "secret",
    "provider",
    "print",
];

/// What may also stand in such a matrix inside a context.
const CONTEXT_BODY: &[&str] = &["expect", "expect-fields", "http", "fetch", "cookies"];

pub(super) fn check(lowering: &mut Lowering<'_, '_>, header: &Header) {
    for (at, item) in lowering.items() {
        typed(lowering, header, at, item);
    }
    for doc in 0..lowering.forest.docs.len() {
        for node in 0..lowering.forest.docs[doc].nodes.len() {
            raw(lowering, header, At { doc, node });
        }
    }
}

/// The `save=` of a saveable read, with whether it binds a name and
/// whether it is secret: the facts the capture rules judge.
fn saveable(item: &Item) -> Option<(Option<bool>, bool, bool, &'static str)> {
    let facts = |save: Option<bool>, named: bool, secret: bool, name: &'static str| {
        Some((save, named, secret, name))
    };
    match item {
        Item::Url(read) => facts(read.save, read.r#as.is_some(), read.secret, "url"),
        Item::Title(read) => facts(read.save, read.r#as.is_some(), read.secret, "title"),
        Item::Text(read) => facts(read.save, read.r#as.is_some(), read.secret, "text"),
        Item::Value(read) => facts(read.save, read.r#as.is_some(), read.secret, "value"),
        Item::HtmlRead(read) => facts(read.save, read.r#as.is_some(), read.secret, "html"),
        Item::AttrRead(read) => facts(read.save, read.r#as.is_some(), read.secret, "attr"),
        // An accumulation is a capture too: `save=` applies to it.
        Item::ListRead(read) => facts(
            read.save,
            read.r#as.is_some() || read.append_to.is_some(),
            read.secret,
            "list",
        ),
        Item::Eval(read) => facts(read.save, read.r#as.is_some(), read.secret, "eval"),
        _ => None,
    }
}

/// Only `attr` and `style` read a name after the kind. A locator there
/// would be passed over, and the field hold the whole item's text.
fn field_argument(lowering: &mut Lowering<'_, '_>, at: At, field: &ListField) {
    let name = field.name.as_str();
    let message = match (field.kind, field.attr_name.as_deref()) {
        (FieldKind::Attr, None) => {
            format!("the field {name:?} names no attribute, as in `field {name:?} attr \"href\"`")
        }
        (FieldKind::Attr | FieldKind::Style, _) | (_, None) => return,
        (kind, Some(given)) => format!(
            "the field {name:?} reads {given:?} nowhere: `{kind}` takes nothing after it, and an \
             element inside the item is named by `of={given:?}`",
            kind = match kind {
                FieldKind::Html => "html",
                FieldKind::Value => "value",
                _ => "text",
            }
        ),
    };
    lowering.refuse(Code::FieldArgument, at, message);
}

/// `save=#true` is a file with a digest: a secret is never one, and a
/// read that binds nothing has nothing to save.
fn capture_save(lowering: &mut Lowering<'_, '_>, at: At, item: &Item) {
    let Some((Some(true), named, secret, name)) = saveable(item) else {
        return;
    };
    if secret {
        lowering.refuse(
            Code::CaptureSaveSecret,
            at,
            format!("`{name} save=#true` with `secret=#true`: a secret capture is never written to a file"),
        );
    }
    if !named {
        lowering.refuse(
            Code::CaptureSaveWithoutAs,
            at,
            format!("`{name} save=#true` names no `as=`, so the step binds nothing to save"),
        );
    }
}

/// The forms of `html`: which options go together.
fn html_form(lowering: &mut Lowering<'_, '_>, at: At, read: &webprobe_kdl::types::HtmlRead) {
    let targeted = read
        .target
        .as_ref()
        .is_some_and(|target| target.as_str() != crate::program::DOCUMENT_TARGET);
    let mut why = Vec::new();
    if read.source {
        if read.target.is_some() {
            why.push("`source=#true` takes no target");
        }
        if read.inner || read.outer {
            why.push("`source=#true` excludes `inner=#true` and `outer=#true`");
        }
        if read.all {
            why.push("`source=#true` excludes `all=#true`");
        }
        if read.shadow {
            why.push("`source=#true` excludes `shadow=#true`");
        }
        if read.min.is_some() {
            why.push("`source=#true` excludes `min=`");
        }
    } else {
        if read.inner && read.outer {
            why.push("`inner=#true` and `outer=#true` exclude each other");
        }
        if (read.inner || read.outer) && !targeted {
            why.push("`inner=#true` and `outer=#true` need a target");
        }
        if read.all && !targeted {
            why.push("`all=#true` needs a target");
        }
        if read.min.is_some() && !read.all {
            why.push("`min=` needs `all=#true`");
        }
    }
    if !why.is_empty() {
        lowering.refuse(
            Code::HtmlForm,
            at,
            format!(
                "an `html` read whose options exclude one another: {}",
                why.join("; ")
            ),
        );
    }
    if read.optional && (read.all || read.source) {
        not_applicable(
            lowering,
            at,
            if read.source {
                "html source=#true"
            } else {
                "html all=#true"
            },
        );
    }
}

/// The options of `list … append-to=`: the bound is required, in
/// 1..=the loop ceiling, and the options mean nothing without the name.
/// Where the read stands and what the appenders of one name share are
/// judged by the scope walk.
fn append_form(lowering: &mut Lowering<'_, '_>, at: At, read: &webprobe_kdl::types::ListRead) {
    let Some(name) = &read.append_to else {
        for (given, option) in [
            (read.append_limit.is_some(), "append-limit="),
            (read.append_overflow.is_some(), "append-overflow="),
        ] {
            if given {
                lowering.refuse(
                    Code::AppendOptionOrphan,
                    at,
                    format!(
                        "`list … {option}` without `append-to=`: there is no accumulation to bound"
                    ),
                );
            }
        }
        return;
    };
    match read.append_limit {
        None => lowering.refuse(
            Code::AppendLimitMissing,
            at,
            format!(
                "`list … append-to={}` names no `append-limit=`: an accumulation is always bounded",
                name.as_str()
            ),
        ),
        Some(limit) if limit == 0 || limit > LOOP_ITERATIONS_MAX => lowering.refuse(
            Code::AppendLimitRange,
            at,
            format!(
                "`append-limit={limit}` is outside 1..={LOOP_ITERATIONS_MAX}, the loop ceiling"
            ),
        ),
        Some(_) => {}
    }
}

/// Rules over a record's typed value.
fn typed(lowering: &mut Lowering<'_, '_>, header: &Header, at: At, item: &Item) {
    capture_save(lowering, at, item);
    if let Item::HtmlRead(read) = item {
        html_form(lowering, at, read);
    }
    if let Item::ListRead(read) = item {
        append_form(lowering, at, read);
        for field in read.fields.iter().flatten() {
            field_argument(lowering, at, field);
        }
    }
    match item {
        Item::WaitAtLeast(wait) if wait.ms > header.wait_cap_ms => lowering.refuse(
            Code::WaitCapExceeded,
            at,
            format!(
                "`wait-at-least {}` exceeds the effective wait cap of {} ms",
                wait.ms, header.wait_cap_ms
            ),
        ),
        Item::Eval(eval) if eval.timeout_ms.is_some_and(|ms| ms > EVAL_TIMEOUT_MAX_MS) => {
            lowering.refuse(
                Code::EvalTimeoutExceeded,
                at,
                format!("an `eval` runs for at most {EVAL_TIMEOUT_MAX_MS} ms"),
            );
        }
        Item::Screenshot(shot) => {
            let given = [shot.scope.is_some(), shot.target.is_some(), shot.rect.is_some()]
                .iter()
                .filter(|given| **given)
                .count();
            if given != 1 {
                lowering.refuse(
                    Code::ScreenshotOneOf,
                    at,
                    format!("a screenshot takes exactly one of scope= (viewport or full), target=<locator> and rect; this one gives {given}"),
                );
            }
        }
        Item::ListRead(read) if read.optional => not_applicable(lowering, at, "list"),
        Item::Count(read) if read.optional => not_applicable(lowering, at, "count"),
        Item::Url(read) | Item::Title(read) if read.optional => {
            let name = lowering.forest.node(at).name.clone();
            not_applicable(lowering, at, &name);
        }
        Item::StorageRead(read) if read.optional && !read.secret => {
            secret_only(lowering, at, "storage");
        }
        Item::ConsoleRead(read) if read.optional => not_applicable(lowering, at, "console"),
        Item::CookiesRead(read) if read.optional && read.name.is_none() && !read.secret => {
            secret_only(lowering, at, "cookies");
        }
        Item::Let(binding) if binding.optional && !binding.secret => {
            secret_only(lowering, at, "let");
        }
        Item::Set(binding) if binding.optional && !binding.secret => {
            secret_only(lowering, at, "set");
        }
        Item::Let(binding) | Item::Set(binding) if binding.default.is_some() => {
            let name = lowering.forest.node(at).name.clone();
            default_form(lowering, at, &name, binding);
        }
        Item::ProviderCall(call) if call.optional => {
            not_applicable(lowering, at, "provider");
        }
        Item::ForcedExtension(forced) => {
            let id = forced.id.as_str();
            let url = forced.update_url.as_str();
            let id_ok = id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte));
            let url_ok = url.starts_with("http://") || url.starts_with("https://");
            if !id_ok || !url_ok {
                lowering.refuse(
                    Code::ExtensionForceInvalid,
                    at,
                    format!(
                        "a `force-extension` takes the policy's 32-letter id and an http(s) \
                         update url; this one gives id {id:?} and update url {url:?}"
                    ),
                );
            }
        }
        Item::Identity(identity) => identity_form(lowering, at, identity),
        Item::Proxy(proxy) => proxy_form(lowering, at, proxy),
        Item::SecretRef(secret) => secret_form(lowering, at, secret),
        Item::SetCookie(set) if set.url.is_none() && set.domain.is_none() => {
            lowering.refuse(
                Code::CookieScopeMissing,
                at,
                format!(
                    "`set-cookie {}` names neither `url=` nor `domain=`, so the jar cannot place it",
                    set.name
                ),
            );
        }
        Item::Param(param) if param.secret && param.default.is_some() => lowering.refuse(
            Code::SecretLiteral,
            at,
            format!("secret `{}` has a default, which would sit verbatim in the persisted input", param.name),
        ),
        Item::Http(http) if http.secret && http.save_body => lowering.refuse(
            Code::SecretBodySaved,
            at,
            "`save-body=#true` on a `secret=#true` request would persist a body that is a secret whole; mark the secrets inside it instead".to_owned(),
        ),
        Item::Fetch(fetch) => fetch_form(lowering, at, fetch),
        Item::Let(binding) | Item::Set(binding)
            if binding.secret && !interpolates(&binding.value) =>
        {
            lowering.refuse(
            Code::SecretLiteral,
            at,
            format!("secret `{}` is a literal; secrets enter through the caller, the environment or a provider", binding.name),
        );
        }
        _ => {}
    }
}

/// A `secret` reference's grammar: one that names no source is refused
/// at its site. One that names a command source is held to the manifest
/// by the host's check, after the plan.
fn secret_form(lowering: &mut Lowering<'_, '_>, at: At, secret: &webprobe_kdl::types::SecretRef) {
    if secret.timeout_ms == Some(0) {
        lowering.refuse(
            Code::SecretTimeoutZero,
            at,
            "`secret` names `timeout-ms=0`, which would end its source before it can answer"
                .to_owned(),
        );
    }
    if let Err(why) = crate::secret::parse(secret.reference.as_str()) {
        lowering.refuse(Code::SecretReference, at, why);
    }
}

/// A `fetch` names a ceiling a document may raise it to: above the
/// plan's, the body is not a file this run was meant to keep.
fn fetch_form(lowering: &mut Lowering<'_, '_>, at: At, fetch: &webprobe_kdl::types::Fetch) {
    if let Some(max_bytes) = fetch.max_bytes
        && max_bytes > crate::policy::FETCH_MAX_BYTES_CEILING
    {
        lowering.refuse(
            Code::FetchMaxBytesRange,
            at,
            format!(
                "`fetch` names `max-bytes={max_bytes}`, above the {} a document may raise it to",
                crate::policy::FETCH_MAX_BYTES_CEILING
            ),
        );
    }
}

/// Whether a declared header value is one the browser can send: at
/// least one byte, at most `IDENTITY_MAX`, and no control character, so
/// a value can never end its header line.
const IDENTITY_MAX: usize = 1024;

fn header_value_ok(value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        Err("is empty")
    } else if value.len() > IDENTITY_MAX {
        Err("is longer than 1024 bytes")
    } else if value.chars().any(char::is_control) {
        Err("holds a control character")
    } else {
        Ok(())
    }
}

/// An `identity` names at least one of its two properties, each a
/// sendable header value.
fn identity_form(
    lowering: &mut Lowering<'_, '_>,
    at: At,
    identity: &webprobe_kdl::types::Identity,
) {
    if identity.user_agent.is_none() && identity.accept_language.is_none() {
        lowering.refuse(
            Code::IdentityInvalid,
            at,
            "an `identity` names neither `user-agent=` nor `accept-language=`, so it declares nothing"
                .to_owned(),
        );
    }
    for (property, value) in [
        ("user-agent", &identity.user_agent),
        ("accept-language", &identity.accept_language),
    ] {
        if let Some(Err(why)) = value.as_deref().map(header_value_ok) {
            lowering.refuse(
                Code::IdentityInvalid,
                at,
                format!("the `identity` `{property}=` {why}"),
            );
        }
    }
}

/// The scheme, host and port of a proxy url, or why it is not one.
fn proxy_parts(url: &str) -> Result<(), String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(format!(
            "{url:?} is not `scheme://host:port`; a proxy is `http://host:port` or `https://host:port`"
        ));
    };
    if !matches!(scheme, "http" | "https") {
        return Err(format!(
            "the proxy scheme {scheme:?} is not one webprobe passes through: only `http` and \
             `https` are accepted (a SOCKS proxy takes no credential through the browser's \
             challenge, so it is refused whole)"
        ));
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Err("the proxy url names no port; write `http://host:port`".to_owned());
    };
    let bracketed = host.starts_with('[') && host.ends_with(']') && host.len() > 2;
    let named = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    if !(bracketed || named) {
        return Err(format!(
            "{host:?} is no proxy host: a hostname, an IPv4 address or a bracketed IPv6 address"
        ));
    }
    if bracketed
        && !host[1..host.len() - 1]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.')
    {
        return Err(format!("{host:?} is no bracketed IPv6 address"));
    }
    match port.parse::<u16>() {
        Ok(number) if number != 0 && port.bytes().all(|byte| byte.is_ascii_digit()) => Ok(()),
        _ => Err(format!(
            "{port:?} is not a port in 1..=65535 (the url has no path, query or fragment)"
        )),
    }
}

/// The `bypass=` list: hosts and patterns separated by `;` or `,`, none
/// empty, no whitespace or control character.
fn bypass_form(value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("is empty");
    }
    if value.len() > 1024 {
        return Err("is longer than 1024 bytes");
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("holds whitespace or a control character");
    }
    if value.split([';', ',']).any(str::is_empty) {
        return Err("holds an empty entry");
    }
    Ok(())
}

/// A `proxy`: the url's form, the bypass list, a credential only
/// through a secret `param`, and the places a proxy does not reach.
fn proxy_form(lowering: &mut Lowering<'_, '_>, at: At, proxy: &webprobe_kdl::types::Proxy) {
    if lowering.segment {
        lowering.refuse(
            Code::ProxyInvalid,
            at,
            "a session segment cannot set the browser process's proxy: the session's browser is \
             already launched, so the option would reach nothing"
                .to_owned(),
        );
    }
    let url = proxy.url.as_str();
    let authority = url.split_once("://").map_or("", |(_, rest)| rest);
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        lowering.refuse(
            Code::ProxyCredentialsLiteral,
            at,
            "the proxy url carries userinfo, a literal credential; the browser ignores it and the \
             document would persist it. Pass `credentials=\"${NAME}\"` of a secret `param` holding \
             `user:password`"
                .to_owned(),
        );
    } else if let Err(why) = proxy_parts(url) {
        lowering.refuse(Code::ProxyInvalid, at, why);
    }
    if let Some(Err(why)) = proxy.bypass.as_deref().map(bypass_form) {
        lowering.refuse(Code::ProxyInvalid, at, format!("the proxy `bypass=` {why}"));
    }
    if let Some(credentials) = &proxy.credentials {
        let named = crate::program::credential_name(credentials.as_str());
        let secret = named.as_deref().is_some_and(|name| {
            lowering.items().iter().any(|(_, item)| {
                matches!(item, Item::Param(param) if param.secret && param.name.as_str() == name)
            })
        });
        if !secret {
            lowering.refuse(
                Code::ProxyCredentialsLiteral,
                at,
                "the proxy `credentials=` is not exactly `${NAME}` of a header `param` marked \
                 `secret=#true`; a credential reaches the browser only through a secret param"
                    .to_owned(),
            );
        }
    }
    let audits = lowering
        .items()
        .iter()
        .any(|(_, item)| matches!(item, Item::Lighthouse(_)));
    if audits {
        lowering.refuse(
            Code::ProxyInvalid,
            at,
            "a `lighthouse` step runs a browser of its own, which the proxy cannot reach, so its \
             traffic would leave unproxied"
                .to_owned(),
        );
    }
}

fn not_applicable(lowering: &mut Lowering<'_, '_>, at: At, name: &str) {
    lowering.refuse(
        Code::OptionalNotApplicable,
        at,
        format!("`{name}` always yields a value, so `optional=#true` has no absence to absorb"),
    );
}

/// A step whose only absorbable miss is a secret under the floor:
/// `optional=#true` is meaningful only beside `secret=#true`.
fn secret_only(lowering: &mut Lowering<'_, '_>, at: At, name: &str) {
    lowering.refuse(
        Code::OptionalNotApplicable,
        at,
        format!(
            "`{name}` always yields a value, so its only absorbable miss is a short secret; \
             `optional=#true` needs `secret=#true`"
        ),
    );
}

/// `default=` on `let` and `set`: a literal beside no secret, standing
/// in for a reference that can name an absent entry.
fn default_form(
    lowering: &mut Lowering<'_, '_>,
    at: At,
    name: &str,
    binding: &webprobe_kdl::types::Let,
) {
    if binding.secret {
        lowering.refuse(
            Code::SecretLiteral,
            at,
            format!(
                "`{name}` marked `secret=#true` has a `default=`, which would sit verbatim in \
                 the document"
            ),
        );
    }
    let mut paths = false;
    if let webprobe_kdl::Value::String(text) = &binding.value {
        let mut from = 0;
        while let Some(reference) = crate::next_interpolation(text, from) {
            paths |= !reference.path.is_empty();
            from = reference.close;
        }
    }
    if !paths {
        lowering.refuse(
            Code::OptionalNotApplicable,
            at,
            format!(
                "`{name}` has a `default=` but its value names no `${{name.path}}` or \
                 `${{name[index]}}` entry, so there is no absence for it to absorb"
            ),
        );
    }
}

fn interpolates(value: &webprobe_kdl::Value) -> bool {
    matches!(value, webprobe_kdl::Value::String(text) if text.contains("${"))
}

/// Rules over a node as written: containers have no typed value.
fn raw(lowering: &mut Lowering<'_, '_>, header: &Header, at: At) {
    let node = lowering.forest.node(at);
    let name = node.name.clone();
    for locator in locators(&name, node) {
        match locator::parse(&locator) {
            Err((code, message)) => lowering.refuse(code, at, message),
            Ok(parsed) => locator_scope(lowering, at, &locator, &parsed),
        }
    }
    match name.as_str() {
        "repeat" if node.arg(0).and_then(Scalar::number) == Some(0) => {
            lowering.refuse(
                Code::LoopBoundZero,
                at,
                "`repeat 0` never runs its body".to_owned(),
            );
        }
        "each" => {
            if node.prop("limit").and_then(Scalar::number) == Some(0) {
                lowering.refuse(
                    Code::LoopBoundZero,
                    at,
                    "`each … limit=0` never runs its body".to_owned(),
                );
            }
            if !whole_reference(node.arg(0)) {
                lowering.refuse(
                    Code::LiteralList,
                    at,
                    "`each` iterates a captured or file-sourced list, written as one `${…}` reference".to_owned(),
                );
            }
        }
        "route" | "response" | "navigation" | "expect-no-request" => {
            let pattern = node.arg(0).and_then(Scalar::text);
            if let Some(why) = pattern
                .and_then(|text| crate::urls::unmatchable(text, name.as_str() == "navigation"))
            {
                lowering.refuse(Code::PatternInvalid, at, format!("`{name}`: {why}"));
            }
        }
        "retry-until" => {
            if node.prop("max").and_then(Scalar::number) == Some(0) {
                lowering.refuse(
                    Code::LoopBoundZero,
                    at,
                    "`retry-until max=0` never polls".to_owned(),
                );
            }
            let until = node
                .children
                .iter()
                .any(|child| lowering.forest.docs[at.doc].nodes[*child].name == "until");
            if !until {
                lowering.refuse(
                    Code::RetryUntilConditionMissing,
                    at,
                    "`retry-until` names no `until` condition, so there is nothing to retry toward"
                        .to_owned(),
                );
            }
        }
        "expect" | "if" | "until" | "is" => comparison(lowering, at),
        "expect-all-matches" => all_matches(lowering, at),
        "wait-url" => scalar_wait_op(lowering, at, "wait-url", 0, "url"),
        "wait-text" => scalar_wait_op(lowering, at, "wait-text", 1, "text"),
        "matrix" => dead_axes(lowering, at),
        "http" | "fetch" => relative_http(lowering, header, at),
        _ => {}
    }
    pageless(lowering, at);
}

/// The locator-typed arguments and properties of a node, by node name.
fn locators(name: &str, node: &crate::tree::Node<'_>) -> Vec<String> {
    let mut found = Vec::new();
    let text = |scalar: Option<&Scalar>| scalar.and_then(Scalar::text).map(str::to_owned);
    let target_arg = matches!(
        name,
        "click"
            | "fill"
            | "hover"
            | "focus"
            | "check"
            | "uncheck"
            | "tap"
            | "scroll"
            | "select"
            | "upload"
            | "mouse-path"
            | "wheel"
            | "set-attr"
            | "remove-attr"
            | "wait"
            | "wait-text"
            | "text"
            | "html"
            | "value"
            | "attr"
            | "list"
            | "count"
            | "style"
            | "box"
            | "natural"
            | "in-frame"
            | "expect-focused"
            | "overflow-x"
    );
    if target_arg
        && let Some(locator) = text(node.arg(0))
        && !(name == "html" && locator == crate::program::DOCUMENT_TARGET)
    {
        found.push(locator);
    }
    if matches!(name, "remove" | "hide" | "mask" | "elide") {
        for arg in &node.args {
            if let Some(locator) = arg.text() {
                found.push(locator.to_owned());
            }
        }
    }
    for key in ["on", "within", "target", "of"] {
        let applies = match key {
            "on" => name == "press",
            "within" => matches!(name, "expect-focused" | "wait-animations-settled"),
            "target" => name == "screenshot",
            _ => name == "field",
        };
        if applies && let Some(locator) = text(node.prop(key)) {
            found.push(locator);
        }
    }
    found
}

/// What the locators a node writes need: an accessibility-tree lookup
/// for `role=` and `label=` locators. A malformed locator adds nothing;
/// its refusal comes from the locator check.
pub(super) fn locator_needs(name: &str, node: &crate::tree::Node<'_>) -> Capabilities {
    fn of(locator: &locator::Locator) -> Capabilities {
        match locator {
            locator::Locator::Role { .. } | locator::Locator::Label { .. } => {
                Capabilities::of(&[Capability::AxTree])
            }
            locator::Locator::FocusedWithin(inner) => of(inner),
            _ => Capabilities::EMPTY,
        }
    }
    locators(name, node)
        .iter()
        .filter_map(|text| locator::parse(text).ok())
        .fold(Capabilities::EMPTY, |needs, parsed| {
            needs.union(of(&parsed))
        })
}

/// A list field's `of=` resolves inside its item and an `in-frame` step
/// inside its frame, where the page-wide accessibility tree does not
/// reach; nor does the text inventory reach inside an item.
fn locator_scope(
    lowering: &mut Lowering<'_, '_>,
    at: At,
    written: &str,
    parsed: &locator::Locator,
) {
    use locator::Locator;
    let parsed = match parsed {
        Locator::FocusedWithin(inner) => inner,
        other => other,
    };
    let tree = matches!(parsed, Locator::Role { .. } | Locator::Label { .. });
    let name = lowering.forest.node(at).name.as_str();
    let place = if name == "field" && (tree || matches!(parsed, Locator::Text { .. })) {
        "a list field's `of=`"
    } else if tree
        // The page of a popup opened in there is a document of its own.
        && ancestors(lowering, at)
            .iter()
            .find(|name| ["in-frame", "page"].contains(&name.as_str()))
            .is_some_and(|name| name == "in-frame")
    {
        "an `in-frame` block"
    } else {
        return;
    };
    let there = if name == "field" {
        "`css=` and `testid=` do"
    } else {
        "`css=`, `testid=` and `text=` do"
    };
    lowering.refuse(
        Code::LocatorScope,
        at,
        format!("`{written}` does not resolve inside {place}: {there}"),
    );
}

fn whole_reference(scalar: Option<&Scalar>) -> bool {
    scalar
        .and_then(Scalar::text)
        .and_then(|text| template::references(text).ok())
        .is_some_and(|refs| matches!(refs.as_slice(), [only] if only.whole))
}

/// The name in a `$name` or `{name}` that was to be a `${name}`.
fn unmarked_reference(text: &str) -> Option<&str> {
    let name = text.strip_prefix('$').map_or_else(
        || text.strip_prefix('{')?.strip_suffix('}'),
        |name| Some(name.strip_prefix('{').map_or(name, |_| "")),
    )?;
    let plain = |sign: char| sign.is_ascii_alphanumeric() || "-_.[]".contains(sign);
    (name.starts_with(|sign: char| sign.is_ascii_lowercase()) && name.chars().all(plain))
        .then_some(name)
}

/// A check compares values, so a locator written as one is only its own
/// spelling: the check would hold or fail whatever the page shows. Beside
/// a value the document read it may well be meant as text.
fn locator_operand(lowering: &mut Lowering<'_, '_>, at: At) {
    let node = lowering.forest.node(at);
    let Some(text) = node.arg(0).and_then(Scalar::text) else {
        return;
    };
    let read = |index| {
        node.arg(index)
            .and_then(Scalar::text)
            .is_some_and(|text: &str| text.contains("${"))
    };
    if !read(0)
        && !read(2)
        && let Some(name) = unmarked_reference(text)
    {
        lowering.refuse(
            Code::InterpolationMalformed,
            at,
            format!("{text:?} is plain text, no reference: write \"${{{name}}}\""),
        );
        return;
    }
    // With a value of its own in it, `label=${q}` may be plain text.
    let kinds: &[&str] = if read(0) {
        &["css=", "testid="]
    } else {
        &[
            "css=", "testid=", "role=", "label=", "label~=", "text=", "text~=",
        ]
    };
    let kind = kinds.iter().find(|kind| text.starts_with(**kind));
    let alike = kind.is_some_and(|kind| {
        let expected = node.arg(2).and_then(Scalar::text);
        expected.is_some_and(|text: &str| text.starts_with(kind))
    });
    if kind.is_some() && !alike && !read(2) {
        let name = node.name.to_owned();
        lowering.refuse(
            Code::OperandLocator,
            at,
            format!(
                "`{name}` compares values, and {text:?} is a locator: read the element first, \
                 as in `text {text:?} as=seen`, and compare \"${{seen}}\""
            ),
        );
    }
}

/// `tol=` belongs to `approx`; the list modes keep their operand
/// shapes, and `in` is refused outright.
fn comparison(lowering: &mut Lowering<'_, '_>, at: At) {
    let node = lowering.forest.node(at);
    let op = node.arg(1).and_then(Scalar::text).unwrap_or("").to_owned();
    if node.name != "is" {
        locator_operand(lowering, at);
    }
    if node.prop("tol").is_some() && op != "approx" {
        lowering.refuse(
            Code::TolWithoutApprox,
            at,
            format!("`tol=` applies to `approx`, not `{op}`"),
        );
    }
    if matches!(op.as_str(), "matches" | "not-matches")
        && let Some(pattern) = literal(node.arg(2))
        && let Err(error) = regex::Regex::new(&pattern)
    {
        lowering.refuse(
            Code::PatternInvalid,
            at,
            format!("the pattern {pattern:?} does not compile: {error}"),
        );
    }
    match op.as_str() {
        "in" => lowering.refuse(
            Code::ListCompareMode,
            at,
            "`in` is not admitted: for one of several values write `matches \"^(a|b)$\"`; a list \
             compares under `count-eq` and `contains-any`"
                .to_owned(),
        ),
        "count-eq" | "contains-any" => list_mode(lowering, at, &op),
        _ => {}
    }
}

/// `expect-all-matches "<text>" "<pattern>" <op> <expected>`: each match
/// is a scalar, so the list modes can never hold, and a literal pattern
/// is compiled here, with its `group=` checked against the groups it has.
fn all_matches(lowering: &mut Lowering<'_, '_>, at: At) {
    let node = lowering.forest.node(at);
    let op = node.arg(2).and_then(Scalar::text).unwrap_or("").to_owned();
    locator_operand(lowering, at);
    if node.prop("tol").is_some() && op != "approx" {
        lowering.refuse(
            Code::TolWithoutApprox,
            at,
            format!("`tol=` applies to `approx`, not `{op}`"),
        );
    }
    if matches!(op.as_str(), "in" | "count-eq" | "contains-any") {
        lowering.refuse(
            Code::ListCompareMode,
            at,
            format!("`expect-all-matches` judges each match, a scalar; `{op}` judges a list"),
        );
    }
    let group = node.prop("group").and_then(Scalar::number);
    if let Some(pattern) = literal(node.arg(1)) {
        match regex::Regex::new(&pattern) {
            Err(error) => lowering.refuse(
                Code::PatternInvalid,
                at,
                format!("the pattern {pattern:?} does not compile: {error}"),
            ),
            Ok(regex) => {
                if let Some(group) = group
                    && group as usize >= regex.captures_len()
                {
                    lowering.refuse(
                        Code::PatternInvalid,
                        at,
                        format!("the pattern {pattern:?} has no capture group {group}"),
                    );
                }
            }
        }
    }
}

/// The list modes judge a list-typed actual, so the actual must be one
/// whole reference (`is` rows judge scalar fields, never lists), and a
/// literal `count-eq` expected must be a nonnegative integer.
fn list_mode(lowering: &mut Lowering<'_, '_>, at: At, op: &str) {
    let node = lowering.forest.node(at);
    if node.name == "is" || !whole_reference(node.arg(0)) {
        lowering.refuse(
            Code::ListOperandRequired,
            at,
            format!("`{op}` judges a list-typed actual, written as one `${{…}}` reference"),
        );
    }
    if op == "count-eq"
        && let Some(expected) = literal(node.arg(2))
        && expected.parse::<u64>().is_err()
    {
        lowering.refuse(
            Code::CountExpectedInvalid,
            at,
            format!("`count-eq` counts against one nonnegative integer, not {expected:?}"),
        );
    }
}

/// One operand's literal text, when no reference interpolates into it;
/// an interpolating operand is judged at run time.
fn literal(scalar: Option<&Scalar>) -> Option<String> {
    Some(match scalar? {
        Scalar::String(text) if !text.contains("${") => text.clone(),
        Scalar::String(_) => return None,
        Scalar::Number(spelled) => spelled.clone(),
        Scalar::Bool(flag) => flag.to_string(),
        Scalar::Null => "null".to_owned(),
    })
}

/// `wait-url` and `wait-text` compare one scalar, the page's URL or an
/// element's text: the list modes and `in` can never hold there.
fn scalar_wait_op(lowering: &mut Lowering<'_, '_>, at: At, step: &str, arg: usize, what: &str) {
    let op = lowering
        .forest
        .node(at)
        .arg(arg)
        .and_then(Scalar::text)
        .unwrap_or("");
    let expected = lowering.forest.node(at).arg(arg + 1);
    if matches!(op, "matches" | "not-matches")
        && let Some(pattern) = literal(expected)
        && let Err(error) = regex::Regex::new(&pattern)
    {
        lowering.refuse(
            Code::PatternInvalid,
            at,
            format!("the pattern {pattern:?} does not compile: {error}"),
        );
    }
    if matches!(op, "in" | "count-eq" | "contains-any") {
        lowering.refuse(
            Code::ListCompareMode,
            at,
            format!(
                "`{step}` compares one {what}; `count-eq` and `contains-any` judge a list-typed actual"
            ),
        );
    }
}

/// Every axis of a matrix must be read by something inside it.
fn dead_axes(lowering: &mut Lowering<'_, '_>, at: At) {
    let doc = &lowering.forest.docs[at.doc];
    let mut read = BTreeSet::new();
    let mut pending = doc.nodes[at.node].children.clone();
    while let Some(node) = pending.pop() {
        let node = &doc.nodes[node];
        let scalars = node
            .args
            .iter()
            .chain(node.props.iter().map(|(_, value)| value));
        for scalar in scalars {
            if let Some(refs) = scalar
                .text()
                .and_then(|text| template::references(text).ok())
            {
                read.extend(refs.into_iter().map(|reference| reference.name));
            }
        }
        pending.extend(node.children.iter().copied());
    }
    let axes: Vec<(usize, String)> = doc.nodes[at.node]
        .children
        .iter()
        .filter(|child| doc.nodes[**child].name == "axis")
        .filter_map(|child| Some((*child, doc.nodes[*child].arg(0)?.text()?.to_owned())))
        .collect();
    for (axis, name) in axes {
        if !read.contains(&name) {
            lowering.refuse(
                Code::DeadAxis,
                At {
                    doc: at.doc,
                    node: axis,
                },
                format!("axis `{name}` multiplies the matrix but no step reads `${{{name}}}`"),
            );
        }
    }
}

/// A context-level `http` with a relative URL needs a `base`.
fn relative_http(lowering: &mut Lowering<'_, '_>, header: &Header, at: At) {
    if header.has_base || parent_name(lowering, at).as_deref() != Some("context") {
        return;
    }
    // `http` takes its method first; `fetch` is a GET and its url leads.
    let name = lowering.forest.node(at).name.clone();
    let position = if name == "fetch" { 0 } else { 1 };
    let url = lowering
        .forest
        .node(at)
        .arg(position)
        .and_then(Scalar::text)
        .unwrap_or("");
    let absolute =
        url.starts_with("http://") || url.starts_with("https://") || url.starts_with("${");
    if !absolute {
        lowering.refuse(
            Code::HttpRelativeWithoutBase,
            at,
            format!("context-level `{name}` to {url:?} is relative and the header has no `base`"),
        );
    }
}

fn parent_name(lowering: &Lowering<'_, '_>, at: At) -> Option<String> {
    let doc = &lowering.forest.docs[at.doc];
    doc.nodes
        .iter()
        .find(|node| node.children.contains(&at.node))
        .map(|node| node.name.clone())
}

/// The names of the nodes around one, the nearest first, within its own
/// document.
fn ancestors(lowering: &Lowering<'_, '_>, at: At) -> Vec<String> {
    let doc = &lowering.forest.docs[at.doc];
    let mut found = Vec::new();
    let mut child = at.node;
    while let Some(parent) = doc
        .nodes
        .iter()
        .position(|node| node.children.contains(&child))
    {
        found.push(doc.nodes[parent].name.clone());
        child = parent;
    }
    found
}

/// A page step under a matrix that has no page around it has nowhere to
/// run.
fn pageless(lowering: &mut Lowering<'_, '_>, at: At) {
    let doc = &lowering.forest.docs[at.doc];
    let node = &doc.nodes[at.node];
    if node.name != "matrix" {
        return;
    }
    let around = ancestors(lowering, at);
    let in_page = around
        .iter()
        .any(|name| matches!(name.as_str(), "page" | "fragment"));
    if in_page {
        return;
    }
    let in_context = around.iter().any(|name| name == "context");
    let offenders: Vec<usize> = node
        .children
        .iter()
        .copied()
        .filter(|child| {
            let name = doc.nodes[*child].name.as_str();
            let allowed = PAGELESS.contains(&name) || (in_context && CONTEXT_BODY.contains(&name));
            !allowed
        })
        .collect();
    for offender in offenders {
        let name = lowering.forest.docs[at.doc].nodes[offender].name.clone();
        lowering.refuse(
            Code::StepOutsidePage,
            At {
                doc: at.doc,
                node: offender,
            },
            format!("`{name}` stands in a matrix with no page around it"),
        );
    }
}

/// Context and page lifecycle over the probe.
pub(super) fn lifecycle(lowering: &mut Lowering<'_, '_>, probe: At) {
    let mut contexts = Vec::new();
    collect(lowering, probe, "context", &mut contexts);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for context in &contexts {
        if let Some(name) = lowering.forest.node(*context).arg(0).and_then(Scalar::text) {
            let name = name.to_owned();
            if !names.insert(name.clone()) {
                lowering.refuse(
                    Code::ContextDuplicate,
                    *context,
                    format!("context `{name}` is declared twice"),
                );
            }
        }
    }
    popups(lowering);
    let mut process: Vec<(At, Vec<String>)> = Vec::new();
    for context in &contexts {
        // A document's context closes at its block's end, so one that
        // opens nothing configures nothing that runs. A session's
        // contexts persist to later segments, which may open the pages.
        if !lowering.segment && !opens_something(lowering, *context) {
            lowering.refuse(
                Code::ContextOpensNothing,
                *context,
                "this context opens no page or request, so its options, scripts and cookies \
                 reach nothing; a `page` beside it runs in its own implicit context, so put \
                 the page inside the context"
                    .to_owned(),
            );
        }
        options(lowering, *context);
        pages(lowering, *context);
        process.push((*context, process_options(lowering, *context)));
    }
    let mut implicit = Vec::new();
    collect_shallow_pages(lowering, probe, &mut implicit);
    for page in implicit {
        process.push((page, Vec::new()));
    }
    if let Some((_, first)) = process.first() {
        let first = first.clone();
        let differing: Vec<At> = process
            .iter()
            .filter(|(_, options)| *options != first)
            .map(|(at, _)| *at)
            .collect();
        for at in differing {
            lowering.refuse(
                Code::ProcessOptionMismatch,
                at,
                "every context of a run shares one browser process, so `persistent-profile`, `extension`, `force-extension`, `client-cert`, `ignore-https-errors` and `proxy` must be identical in each".to_owned(),
            );
        }
    }
    // A forced extension's content scripts run only in the browser's
    // own default context; in a created context nothing injects, and a
    // silent non-injection is never a passing run.
    let mut unpacked = Vec::new();
    let mut forced = Vec::new();
    let mut profiles = Vec::new();
    collect(lowering, probe, "extension", &mut unpacked);
    collect(lowering, probe, "force-extension", &mut forced);
    collect(lowering, probe, "persistent-profile", &mut profiles);
    if let (Some(at), true) = (unpacked.first(), profiles.is_empty()) {
        lowering.refuse(
            Code::ExtensionProfileMissing,
            *at,
            "an extension's content scripts run only in the browser's own default \
             context, so the run must also name a `persistent-profile`"
                .to_owned(),
        );
    }
    if let (Some(at), true) = (forced.first(), profiles.is_empty()) {
        lowering.refuse(
            Code::ExtensionForceInvalid,
            *at,
            "a forced extension's content scripts run only in the browser's own default \
             context, so the run must also name a `persistent-profile`"
                .to_owned(),
        );
    }
}

/// Every descendant named `name`, not descending into a match.
fn collect(lowering: &Lowering<'_, '_>, at: At, name: &str, found: &mut Vec<At>) {
    for child in lowering.forest.node(at).children.clone() {
        let child = At {
            doc: at.doc,
            node: child,
        };
        if lowering.forest.node(child).name == name {
            found.push(child);
        } else {
            collect(lowering, child, name, found);
        }
    }
}

/// Whether a context holds a page or a request, directly or in a matrix.
fn opens_something(lowering: &Lowering<'_, '_>, at: At) -> bool {
    lowering.forest.node(at).children.iter().any(|child| {
        let child = At {
            doc: at.doc,
            node: *child,
        };
        match lowering.forest.node(child).name.as_str() {
            "page" | "http" | "fetch" => true,
            "matrix" => opens_something(lowering, child),
            _ => false,
        }
    })
}

/// Pages with no context around them, each its own implicit context.
fn collect_shallow_pages(lowering: &Lowering<'_, '_>, at: At, found: &mut Vec<At>) {
    for child in lowering.forest.node(at).children.clone() {
        let child = At {
            doc: at.doc,
            node: child,
        };
        match lowering.forest.node(child).name.as_str() {
            "page" => found.push(child),
            "matrix" => collect_shallow_pages(lowering, child, found),
            _ => {}
        }
    }
}

fn options(lowering: &mut Lowering<'_, '_>, context: At) {
    let mut opened = false;
    let mut seen: Vec<String> = Vec::new();
    for child in lowering.forest.node(context).children.clone() {
        let at = At {
            doc: context.doc,
            node: child,
        };
        let name = lowering.forest.node(at).name.clone();
        if matches!(name.as_str(), "page" | "http" | "fetch" | "matrix") {
            opened = true;
        } else if CONTEXT_OPTIONS.contains(&name.as_str()) {
            if name == "identity" {
                if seen.contains(&name) {
                    lowering.refuse(
                        Code::IdentityInvalid,
                        at,
                        "`identity` is written twice in one context".to_owned(),
                    );
                }
                seen.push(name.clone());
            }
            if opened {
                lowering.refuse(
                    Code::ContextOptionOrder,
                    at,
                    format!("context option `{name}` follows the context's first page or request"),
                );
            }
            if PROCESS_OPTIONS.contains(&name.as_str()) && name != "client-cert" {
                // An unpacked and a forced extension are the run's one
                // extension in two spellings; either form twice is the
                // same repeat.
                let option = match name.as_str() {
                    "extension" | "force-extension" => "extension".to_owned(),
                    other => other.to_owned(),
                };
                if seen.contains(&option) {
                    lowering.refuse(
                        Code::ProcessOptionRepeated,
                        at,
                        format!("`{name}` is written twice in one context"),
                    );
                }
                seen.push(option);
            }
        }
    }
}

/// The process options of one context, as written, in a stable order.
fn process_options(lowering: &Lowering<'_, '_>, context: At) -> Vec<String> {
    let mut written: Vec<String> = lowering
        .forest
        .node(context)
        .children
        .iter()
        .map(|child| &lowering.forest.docs[context.doc].nodes[*child])
        .filter(|node| PROCESS_OPTIONS.contains(&node.name.as_str()))
        .map(|node| format!("{} {:?} {:?}", node.name, node.args, node.props))
        .collect();
    written.sort();
    written
}

/// Page re-entry and `close-page` within one context.
fn pages(lowering: &mut Lowering<'_, '_>, context: At) {
    let mut opened: Vec<String> = Vec::new();
    let mut closed: Vec<String> = Vec::new();
    for child in lowering.forest.node(context).children.clone() {
        let at = At {
            doc: context.doc,
            node: child,
        };
        let node = lowering.forest.node(at);
        let name = node.arg(0).and_then(Scalar::text).map(str::to_owned);
        match (node.name.as_str(), name) {
            ("page", Some(name)) => {
                if closed.contains(&name) {
                    lowering.refuse(Code::PageClosed, at, format!("page `{name}` was closed"));
                }
                opened.push(name);
            }
            ("close-page", Some(name)) => {
                if closed.contains(&name) {
                    lowering.refuse(
                        Code::PageClosed,
                        at,
                        format!("page `{name}` is already closed"),
                    );
                } else if !opened.contains(&name) {
                    lowering.refuse(
                        Code::PageUnknown,
                        at,
                        format!("no page `{name}` is open in this context"),
                    );
                }
                closed.push(name);
            }
            _ => {}
        }
    }
}

/// A `popup` binds its page under the block's own name: a nested
/// `page` re-enters that page by the same name, and the name may not
/// already be a page name of the document, which would make the
/// re-entry ambiguous.
fn popups(lowering: &mut Lowering<'_, '_>) {
    // Fragments stand beside the probe, in this document and in the
    // imported ones; a popup in either binds the same way.
    let mut found = Vec::new();
    let mut pages = Vec::new();
    for doc in 0..lowering.forest.docs.len() {
        for root in lowering.forest.docs[doc].roots.clone() {
            let at = At { doc, node: root };
            collect_all(lowering, at, "popup", &mut found);
            collect_all(lowering, at, "page", &mut pages);
        }
    }
    let named = |lowering: &Lowering<'_, '_>, at: At| {
        lowering
            .forest
            .node(at)
            .arg(0)
            .and_then(Scalar::text)
            .map(str::to_owned)
    };
    let mut popup_names = Vec::new();
    for popup in &found {
        let Some(name) = named(lowering, *popup) else {
            continue;
        };
        let inner: Vec<At> = lowering
            .forest
            .node(*popup)
            .children
            .iter()
            .map(|child| At {
                doc: popup.doc,
                node: *child,
            })
            .filter(|child| lowering.forest.node(*child).name == "page")
            .collect();
        for page in &inner {
            let written = named(lowering, *page);
            if written.as_deref() != Some(name.as_str()) {
                lowering.refuse(
                    Code::PopupPageName,
                    *page,
                    format!(
                        "a `page` inside `popup {name:?}` re-enters the popup by its name, so it \
                         is written `page {name:?}`, not {}",
                        written.map_or_else(
                            || "an unnamed page".to_owned(),
                            |w| format!("`page {w:?}`")
                        )
                    ),
                );
            }
        }
        popup_names.push((*popup, name, inner));
    }
    for (popup, name, inner) in &popup_names {
        let clash = pages.iter().any(|page| {
            !inner.contains(page) && named(lowering, *page).as_deref() == Some(name.as_str())
        }) || popup_names
            .iter()
            .any(|(other, theirs, _)| other != popup && theirs == name);
        if clash {
            lowering.refuse(
                Code::PopupNameTaken,
                *popup,
                format!(
                    "`popup {name:?}` names a page the document already names; a popup's name \
                     is its own, so its nested `page {name:?}` can only mean the popup"
                ),
            );
        }
    }
}

/// Every descendant named `name`, descending into matches too.
fn collect_all(lowering: &Lowering<'_, '_>, at: At, name: &str, found: &mut Vec<At>) {
    for child in lowering.forest.node(at).children.clone() {
        let child = At {
            doc: at.doc,
            node: child,
        };
        if lowering.forest.node(child).name == name {
            found.push(child);
        }
        collect_all(lowering, child, name, found);
    }
}

/// Under the light class one browser holds one live target (the
/// recorded cardinality verdict): sequential pages are admissible, a
/// page live beside another page's open is refused.
pub(super) fn light_cardinality(lowering: &mut Lowering<'_, '_>, probe: At) {
    let mut contexts = Vec::new();
    collect(lowering, probe, "context", &mut contexts);
    for context in contexts {
        let mut live = Vec::new();
        walk_cardinality(lowering, context, &mut live);
    }
}

/// One context's children in order, refusing a page that opens while
/// another is live: named pages stay live until `close-page`, an
/// anonymous page closes at its block's end, and a matrix's cells
/// open their own against the outer live set.
fn walk_cardinality(lowering: &mut Lowering<'_, '_>, at: At, live: &mut Vec<String>) {
    for child in lowering.forest.node(at).children.clone() {
        let child_at = At {
            doc: at.doc,
            node: child,
        };
        let node = lowering.forest.node(child_at);
        let name = || node.arg(0).and_then(Scalar::text).map(str::to_owned);
        match node.name.as_str() {
            "page" => {
                if let Some(live_name) = live.first() {
                    lowering.refuse(
                        Code::LightCardinality,
                        child_at,
                        format!(
                            "page {} opens while page {live_name:?} is still live; under \
                             `class light` one target is live at a time",
                            name().unwrap_or_default()
                        ),
                    );
                }
                if let Some(name) = name() {
                    live.push(name);
                }
            }
            "close-page" => {
                if let Some(name) = name() {
                    live.retain(|open| open != &name);
                }
            }
            "matrix" => {
                let mut cells = live.clone();
                walk_cardinality(lowering, child_at, &mut cells);
            }
            _ => {}
        }
    }
}
