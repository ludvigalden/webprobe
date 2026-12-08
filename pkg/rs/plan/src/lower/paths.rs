//! Imports and host paths: depth, count, repetition, and containment
//! under the document root.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use webprobe_kdl::{Item, TypedItem};

use super::Lowering;
use crate::fs::HostFs;
use crate::policy::IMPORT_MAX_COUNT;
use crate::refusal::{Code, Site};
use crate::tree::{At, Scalar};

/// Check every import and host path; returns the import count.
pub(super) fn check(lowering: &mut Lowering<'_, '_>, root: &Path) -> usize {
    let Some(root) = lowering.fs.canonicalize(root) else {
        // The caller placed the read copy in the root, so it exists; a
        // root that no longer resolves contains nothing.
        let site = Site::new(&lowering.forest.docs[0].path, 1, 1);
        lowering.refusals.push(
            Code::PathEscapesRoot,
            &site,
            format!("the document root {} no longer resolves", root.display()),
        );
        return 0;
    };
    let entry = lowering.forest.docs[0].source;
    let mut count = 0;
    let mut seen: BTreeMap<PathBuf, String> = BTreeMap::new();
    for item in lowering.reading.items() {
        let TypedItem::Import(request) = item else {
            continue;
        };
        let Some(doc) = lowering.forest.doc_of(request.node.source.0) else {
            continue;
        };
        let at = At {
            doc,
            node: request.node.index as usize,
        };
        if request.node.source.0 != entry {
            lowering.refuse(
                Code::ImportDepth,
                at,
                format!(
                    "{:?} is imported by an imported document; only the probe imports",
                    request.expression
                ),
            );
            continue;
        }
        count += 1;
        if count == IMPORT_MAX_COUNT + 1 {
            lowering.refuse(
                Code::ImportCount,
                at,
                format!("a document imports at most {IMPORT_MAX_COUNT} files"),
            );
        }
        for target in &request.targets {
            let path = root.join(target);
            match contained(lowering.fs, &root, &path) {
                Ok(real) => {
                    if let Some(first) = seen.get(&real) {
                        lowering.refuse(
                            Code::ImportRepeated,
                            at,
                            format!(
                                "{:?} imports the file {first:?} already imported",
                                request.expression
                            ),
                        );
                    } else {
                        seen.insert(real, request.expression.clone());
                    }
                }
                Err(why) => lowering.refuse(
                    Code::ImportEscapesRoot,
                    at,
                    format!("{:?} {why}", request.expression),
                ),
            }
        }
    }
    host_paths(lowering, &root);
    count
}

/// Every host path a step names must stay under the root once symlinks
/// are followed. A path that does not exist yet is checked through its
/// deepest existing ancestor.
fn host_paths(lowering: &mut Lowering<'_, '_>, root: &Path) {
    for (at, item) in lowering.items() {
        for path in written(item) {
            let prefix = literal_prefix(&path);
            if let Err(why) = contained(lowering.fs, root, &root.join(prefix)) {
                lowering.refuse(Code::PathEscapesRoot, at, format!("{path:?} {why}"));
            }
        }
    }
    for doc in 0..lowering.forest.docs.len() {
        for node in 0..lowering.forest.docs[doc].nodes.len() {
            let at = At { doc, node };
            let node = lowering.forest.node(at);
            if node.name != "serve" {
                continue;
            }
            if let Some(path) = node.arg(0).and_then(Scalar::text).map(str::to_owned)
                && let Err(why) = contained(lowering.fs, root, &root.join(&path))
            {
                lowering.refuse(Code::PathEscapesRoot, at, format!("{path:?} {why}"));
            }
        }
    }
}

/// The host paths a typed value names, as written.
pub(super) fn written(item: &Item) -> Vec<String> {
    let text = |path: &webprobe_kdl::types::HostPath| path.as_str().to_owned();
    match item {
        Item::ConstFrom(read) => vec![text(&read.path)],
        Item::ReadFile(read) => vec![text(&read.path)],
        Item::LoadCookies(load) => vec![text(&load.path)],
        Item::CookiesRead(read) => read.save.iter().map(text).collect(),
        Item::Glob(read) => vec![text(&read.pattern)],
        Item::Upload(upload) => upload.files.iter().map(text).collect(),
        Item::Route(route) => route.body_file.iter().map(text).collect(),
        Item::Http(http) => http.body_file.iter().map(text).collect(),
        Item::ClientCert(cert) => [
            Some(&cert.cert_file),
            Some(&cert.key_file),
            cert.ca_file.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(text)
        .collect(),
        Item::Extension(option) | Item::PersistentProfile(option) => vec![text(&option.path)],
        Item::InitScript(script) => script.file.iter().map(text).collect(),
        _ => Vec::new(),
    }
}

/// The part of a path before its first glob metacharacter's segment.
fn literal_prefix(path: &str) -> &str {
    match path.find(['*', '?', '[', '{']) {
        Some(at) => path[..at].rfind('/').map_or("", |slash| &path[..slash]),
        None => path,
    }
}

/// The canonical path when `path` stays under `root`, as `fs` resolves
/// it; otherwise why not.
pub(super) fn contained(fs: &dyn HostFs, root: &Path, path: &Path) -> Result<PathBuf, String> {
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err("climbs out with `..`".to_owned());
    }
    let mut existing = path;
    let mut rest = Vec::new();
    let real = loop {
        match fs.canonicalize(existing) {
            Some(real) => break real,
            None => match (existing.parent(), existing.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name.to_owned());
                    existing = parent;
                }
                _ => return Err("does not resolve".to_owned()),
            },
        }
    };
    if !real.starts_with(root) {
        return Err(format!(
            "resolves to {} outside the document root {}",
            real.display(),
            root.display()
        ));
    }
    Ok(rest.iter().rev().fold(real, |path, name| path.join(name)))
}
