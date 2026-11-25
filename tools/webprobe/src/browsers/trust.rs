//! The roots a download verifies its server against: webprobe's
//! built-in Mozilla roots, or the trust store the host names through
//! the OpenSSL variables. Verification itself is never switched off.

use std::fs;
use std::path::Path;

use ureq::tls::{Certificate, PemItem, RootCerts};
use webprobe_report::Code;

use crate::Failure;

/// A PEM file of trusted certificates, as OpenSSL and curl read it.
const CERT_FILE: &str = "SSL_CERT_FILE";
/// Directories of PEM certificate files, separated by `:`.
const CERT_DIR: &str = "SSL_CERT_DIR";

/// The roots for a download. Neither variable set (or both empty):
/// the built-in roots. Either set: the certificates they name, and
/// those alone, as OpenSSL and curl take them. A named file or
/// directory that cannot be read, or a store that holds no
/// certificate, refuses the install before anything is written; it is
/// never quietly replaced by the built-in roots.
pub(super) fn roots() -> Result<RootCerts, Failure> {
    let file = std::env::var_os(CERT_FILE).filter(|value| !value.is_empty());
    let dirs = std::env::var_os(CERT_DIR).filter(|value| !value.is_empty());
    if file.is_none() && dirs.is_none() {
        return Ok(RootCerts::WebPki);
    }
    let mut certs = Vec::new();
    if let Some(file) = &file {
        let path = Path::new(file);
        let bytes = fs::read(path).map_err(|error| refused(CERT_FILE, path, &error.to_string()))?;
        let found = pem_certificates(&bytes);
        if found.is_empty() {
            return Err(refused(CERT_FILE, path, "it holds no PEM certificate"));
        }
        certs.extend(found);
    }
    if let Some(dirs) = &dirs {
        for dir in std::env::split_paths(dirs).filter(|dir| !dir.as_os_str().is_empty()) {
            let entries =
                fs::read_dir(&dir).map_err(|error| refused(CERT_DIR, &dir, &error.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|error| refused(CERT_DIR, &dir, &error.to_string()))?;
                // A directory also holds CRLs, keys and other files; a
                // file that is no PEM certificate adds nothing.
                if let Ok(bytes) = fs::read(entry.path()) {
                    certs.extend(pem_certificates(&bytes));
                }
            }
        }
    }
    if certs.is_empty() {
        return Err(Failure::coded(
            Code::BrowserInstallMissing,
            format!("{CERT_DIR} names no PEM certificate, so no server could be trusted"),
        ));
    }
    Ok(RootCerts::new_with_certs(&certs))
}

/// Every certificate of a PEM bundle; keys and malformed blocks are
/// left out.
fn pem_certificates(bytes: &[u8]) -> Vec<Certificate<'static>> {
    ureq::tls::parse_pem(bytes)
        .filter_map(|item| match item {
            Ok(PemItem::Certificate(cert)) => Some(cert),
            _ => None,
        })
        .collect()
}

fn refused(var: &str, path: &Path, why: &str) -> Failure {
    Failure::coded(
        Code::BrowserInstallMissing,
        format!(
            "{var} names {}, which cannot serve as the download's trust store: {why}",
            path.display()
        ),
    )
}
