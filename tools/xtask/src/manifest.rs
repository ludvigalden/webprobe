//! The browser manifest builder and its offline form check. A sha256 or
//! cross-check mismatch fails the build before anything is written; the
//! policy is in this crate's README.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use md5::Md5;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::config::AutoHeaderValue;
use webprobe::manifest::{self, Arch, Kind, Manifest, Os};

/// The committed manifest, relative to the workspace root.
pub(crate) const MANIFEST: &str = "tools/webprobe/browsers.manifest.json";

const CFT_VERSION: &str = "156.0.8078.73";
const CFT_REVISION: &str = "1706539";
const LIGHTPANDA_VERSION: &str = "1.0.2";

/// No artifact is read past this many bytes.
const BODY_LIMIT: u64 = 1 << 30;
/// Metadata documents are small; anything larger is refused.
const JSON_LIMIT: u64 = 4 << 20;

/// Check a manifest file's form, offline.
pub(crate) fn check(path: &Path) -> Result<(), Vec<String>> {
    let text = fs::read_to_string(path)
        .map_err(|error| vec![format!("manifest: cannot read {}: {error}", path.display())])?;
    let manifest = Manifest::parse(&text)
        .map_err(|error| vec![format!("manifest: {} is invalid: {error}", path.display())])?;
    println!(
        "ok: {} is well-formed ({} entries)",
        path.display(),
        manifest.entries().len()
    );
    Ok(())
}

/// Build the manifest from upstream and write it to `root`'s committed
/// path, or fail before writing anything.
pub(crate) fn build(root: &Path) -> Result<(), Vec<String>> {
    let net = Net::new();
    let mut entries = Vec::new();
    let mut findings = Vec::new();

    let cft = net.json(&format!(
        "https://googlechromelabs.github.io/chrome-for-testing/{CFT_VERSION}.json"
    ));
    let release = net.json(&format!(
        "https://api.github.com/repos/lightpanda-io/browser/releases/tags/{LIGHTPANDA_VERSION}"
    ));
    let (cft, release) = match (cft, release) {
        (Ok(cft), Ok(release)) => (cft, release),
        (cft, release) => {
            findings.extend(cft.err());
            findings.extend(release.err());
            return Err(findings);
        }
    };

    for os in Os::ALL {
        for arch in Arch::ALL {
            match chromium(&net, &cft, os, arch) {
                Ok(entry) => entries.push(entry),
                Err(finding) => findings.push(finding),
            }
            match headless_shell(&net, &cft, os, arch) {
                Ok(entry) => entries.push(entry),
                Err(finding) => findings.push(finding),
            }
            match lightpanda(&net, &release, os, arch) {
                Ok(entry) => entries.push(entry),
                Err(finding) => findings.push(finding),
            }
        }
    }
    if let Err(finding) = playwright_redirect(&net) {
        findings.push(finding);
    }
    if !findings.is_empty() {
        findings.push(format!("manifest: nothing written to {MANIFEST}"));
        return Err(findings);
    }

    let value = json!({
        "schemaVersion": 1,
        "provenance": provenance(&utc_date(SystemTime::now())?),
        "entries": entries,
    });
    let text = Manifest::from_value(&value)
        .map_err(|error| vec![format!("manifest: the built manifest is invalid: {error}")])?
        .render();
    Manifest::parse(&text).map_err(|error| {
        vec![format!(
            "manifest: the rendered manifest does not re-parse: {error}"
        )]
    })?;
    publish(&root.join(MANIFEST), &text)?;
    println!("ok: wrote {MANIFEST} ({} entries)", entries.len());
    Ok(())
}

fn chromium(net: &Net, cft: &Value, os: Os, arch: Arch) -> Result<Value, String> {
    let platform = manifest::cft_platform(os, arch);
    let url = manifest::artifact_url(Kind::Chromium, os, arch, CFT_VERSION);
    let label = format!(
        "chromium {} {} {CFT_VERSION}",
        os.spelling(),
        arch.spelling()
    );

    if cft["version"] != CFT_VERSION || cft["revision"] != CFT_REVISION {
        return Err(format!(
            "manifest: {label}: the Chrome for Testing version document names version {} revision {}, not {CFT_VERSION} revision {CFT_REVISION}",
            cft["version"], cft["revision"]
        ));
    }
    let listed = cft["downloads"]["chrome"].as_array().is_some_and(|list| {
        list.iter()
            .any(|item| item["platform"] == platform && item["url"] == url.as_str())
    });
    if !listed {
        return Err(format!(
            "manifest: {label}: the Chrome for Testing version document does not list {url}"
        ));
    }

    let download = net
        .download(&url)
        .map_err(|error| format!("manifest: {label}: {error}"))?;
    let upstream = download.goog_md5.as_deref().ok_or_else(|| {
        format!("manifest: {label}: {url} carries no x-goog-hash md5 to cross-check")
    })?;
    if upstream != download.md5_base64 {
        return Err(format!(
            "manifest: {label}: md5 mismatch: GCS x-goog-hash md5={upstream}, computed md5={}",
            download.md5_base64
        ));
    }
    println!(
        "cross-check {label}: sha256 {} size {}; GCS md5={upstream} matches the computed md5; listed in the version document at revision {CFT_REVISION}",
        download.sha256, download.size
    );
    Ok(json!({
        "kind": "chromium",
        "os": os.spelling(),
        "arch": arch.spelling(),
        "version": CFT_VERSION,
        "revision": CFT_REVISION,
        "url": url,
        "sha256": download.sha256,
        "size": download.size,
        "branding": "google",
    }))
}

/// The headless-shell variant entry: the same Chrome for Testing
/// version and revision, from the same version document's
/// `chrome-headless-shell` download list, md5-cross-checked like the
/// full build.
fn headless_shell(net: &Net, cft: &Value, os: Os, arch: Arch) -> Result<Value, String> {
    let platform = manifest::cft_platform(os, arch);
    let url = manifest::artifact_url(Kind::HeadlessShell, os, arch, CFT_VERSION);
    let label = format!(
        "headless-shell {} {} {CFT_VERSION}",
        os.spelling(),
        arch.spelling()
    );

    if cft["version"] != CFT_VERSION || cft["revision"] != CFT_REVISION {
        return Err(format!(
            "manifest: {label}: the Chrome for Testing version document names version {} \
             revision {}, not {CFT_VERSION} revision {CFT_REVISION}",
            cft["version"], cft["revision"]
        ));
    }
    let listed = cft["downloads"]["chrome-headless-shell"]
        .as_array()
        .is_some_and(|list| {
            list.iter()
                .any(|item| item["platform"] == platform && item["url"] == url.as_str())
        });
    if !listed {
        return Err(format!(
            "manifest: {label}: the Chrome for Testing version document does not list {url}"
        ));
    }

    let download = net
        .download(&url)
        .map_err(|error| format!("manifest: {label}: {error}"))?;
    let upstream = download.goog_md5.as_deref().ok_or_else(|| {
        format!("manifest: {label}: {url} carries no x-goog-hash md5 to cross-check")
    })?;
    if upstream != download.md5_base64 {
        return Err(format!(
            "manifest: {label}: md5 mismatch: GCS x-goog-hash md5={upstream}, computed md5={}",
            download.md5_base64
        ));
    }
    println!(
        "cross-check {label}: sha256 {} size {}; GCS md5={upstream} matches the computed md5; \
         listed in the version document at revision {CFT_REVISION}",
        download.sha256, download.size
    );
    Ok(json!({
        "kind": "headless-shell",
        "os": os.spelling(),
        "arch": arch.spelling(),
        "version": CFT_VERSION,
        "revision": CFT_REVISION,
        "url": url,
        "sha256": download.sha256,
        "size": download.size,
        "branding": "google",
    }))
}

fn lightpanda(net: &Net, release: &Value, os: Os, arch: Arch) -> Result<Value, String> {
    let url = manifest::artifact_url(Kind::Lightpanda, os, arch, LIGHTPANDA_VERSION);
    let label = format!(
        "lightpanda {} {} {LIGHTPANDA_VERSION}",
        os.spelling(),
        arch.spelling()
    );
    let name = url.rsplit('/').next().unwrap_or_default();

    if release["tag_name"] != LIGHTPANDA_VERSION
        || release["draft"] != false
        || release["prerelease"] != false
    {
        return Err(format!(
            "manifest: {label}: the GitHub release {LIGHTPANDA_VERSION} is not a published, final release"
        ));
    }
    let asset = release["assets"]
        .as_array()
        .and_then(|assets| assets.iter().find(|asset| asset["name"] == name))
        .ok_or_else(|| format!("manifest: {label}: the release has no asset {name}"))?;
    if asset["browser_download_url"] != url.as_str() {
        return Err(format!(
            "manifest: {label}: the release asset {name} downloads from {}, not {url}",
            asset["browser_download_url"]
        ));
    }
    let digest = asset["digest"]
        .as_str()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .ok_or_else(|| {
            format!("manifest: {label}: the release asset {name} carries no sha256 digest")
        })?;

    let download = net
        .download(&url)
        .map_err(|error| format!("manifest: {label}: {error}"))?;
    if digest != download.sha256 {
        return Err(format!(
            "manifest: {label}: sha256 mismatch: GitHub digest sha256:{digest}, computed sha256:{}",
            download.sha256
        ));
    }
    if asset["size"].as_u64() != Some(download.size) {
        return Err(format!(
            "manifest: {label}: size mismatch: GitHub asset size {}, downloaded {}",
            asset["size"], download.size
        ));
    }
    println!(
        "cross-check {label}: sha256 {} size {}; GitHub release digest and size match",
        download.sha256, download.size
    );
    Ok(json!({
        "kind": "lightpanda",
        "os": os.spelling(),
        "arch": arch.spelling(),
        "version": LIGHTPANDA_VERSION,
        "url": url,
        "sha256": download.sha256,
        "size": download.size,
    }))
}

/// The Playwright CDN serves the linux-arm64 build by redirecting to the
/// same object the manifest pins; the provenance says so, so the build
/// proves it.
fn playwright_redirect(net: &Net) -> Result<(), String> {
    let from = format!(
        "https://cdn.playwright.dev/builds/cft/{CFT_VERSION}/linux-arm64/chrome-linux-arm64.zip"
    );
    let to = manifest::artifact_url(Kind::Chromium, Os::Linux, Arch::Arm64, CFT_VERSION);
    let response = net
        .unredirected
        .head(&from)
        .call()
        .map_err(|error| format!("manifest: HEAD {from}: {error}"))?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if status != 307 || location != to {
        return Err(format!(
            "manifest: {from} answers {status} to `{location}`, not 307 to {to}"
        ));
    }
    println!("cross-check playwright cdn: {from} answers 307 to {to}");
    Ok(())
}

fn provenance(built: &str) -> Value {
    let cft = "https://storage.googleapis.com/chrome-for-testing-public";
    json!({
        "built": built,
        "chromium_source": format!(
            "Chrome for Testing stable {CFT_VERSION} (revision {CFT_REVISION}), pinned directly from {cft}: the full chrome-<platform>.zip build; the revision and every URL are confirmed against the version document https://googlechromelabs.github.io/chrome-for-testing/{CFT_VERSION}.json"
        ),
        "chromium_sha256": "computed by the manifest build over each downloaded artifact and cross-checked against the GCS x-goog-hash md5; Chrome for Testing publishes no sha256, and the md5 is a build-time check only, never trusted at install",
        "chromium_linux_arm64": "re-verified present on 2026-10-28: the linux-arm64 artifact answers 200 and the version document lists it; the earlier premise that Chrome for Testing ships no linux-arm64 build is stale, so the rule to use Chrome for Testing wherever it exists applies to linux-arm64 too",
        "chromium_playwright_cdn": format!(
            "https://cdn.playwright.dev/builds/cft/{CFT_VERSION}/linux-arm64/chrome-linux-arm64.zip answers 307 with the same {cft} object as its location; the manifest pins that object directly"
        ),
        "headless_shell_source": format!(
            "Chrome for Testing headless shell {CFT_VERSION} (revision {CFT_REVISION}), the chrome-headless-shell-<platform>.zip build of the same release, pinned from {cft} beside the full build and listed in the same version document; installable only through browsers install --variant headless-shell and runnable only through an explicit variant selection"
        ),
        "lightpanda_source": format!(
            "lightpanda {LIGHTPANDA_VERSION} release assets lightpanda-<arch>-<os> from https://github.com/lightpanda-io/browser/releases/tag/{LIGHTPANDA_VERSION}: pinned and installable, not the light-class default"
        ),
        "lightpanda_sha256": "computed by the manifest build over each downloaded asset and cross-checked against the GitHub release asset digest and size",
    })
}

/// Write through a temporary sibling and rename, so a failed write
/// leaves the committed file as it was.
fn publish(path: &Path, text: &str) -> Result<(), Vec<String>> {
    let temporary: PathBuf = path.with_extension("json.tmp");
    let written = fs::File::create(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, path));
    written.map_err(|error| {
        let _ = fs::remove_file(&temporary);
        vec![format!(
            "manifest: cannot write {}: {error}",
            path.display()
        )]
    })
}

struct Download {
    sha256: String,
    md5_base64: String,
    size: u64,
    goog_md5: Option<String>,
}

struct Net {
    agent: Agent,
    unredirected: Agent,
}

impl Net {
    fn new() -> Self {
        let agent = |redirects: u32| -> Agent {
            Agent::config_builder()
                .https_only(true)
                .max_redirects(redirects)
                .timeout_connect(Some(Duration::from_secs(30)))
                .timeout_recv_body(Some(Duration::from_secs(60)))
                // Hash the bytes as stored: no transfer decoding.
                .accept_encoding(AutoHeaderValue::None)
                .build()
                .into()
        };
        Self {
            agent: agent(5),
            unredirected: agent(0),
        }
    }

    fn json(&self, url: &str) -> Result<Value, String> {
        let response = self
            .agent
            .get(url)
            .header("Accept", "application/json")
            .call()
            .map_err(|error| format!("manifest: GET {url}: {error}"))?;
        let text = response
            .into_body()
            .into_with_config()
            .limit(JSON_LIMIT)
            .read_to_string()
            .map_err(|error| format!("manifest: GET {url}: {error}"))?;
        serde_json::from_str(&text).map_err(|error| format!("manifest: {url} is not JSON: {error}"))
    }

    /// Stream an artifact through both hashes without keeping it.
    fn download(&self, url: &str) -> Result<Download, String> {
        let response = self
            .agent
            .get(url)
            .call()
            .map_err(|error| format!("GET {url}: {error}"))?;
        let goog_md5 = response
            .headers()
            .get_all("x-goog-hash")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .find_map(|item| item.trim().strip_prefix("md5=").map(str::to_owned));
        let declared = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        let mut reader = response
            .into_body()
            .into_with_config()
            .limit(BODY_LIMIT)
            .reader();
        let mut sha256 = Sha256::new();
        let mut md5 = Md5::new();
        let mut size = 0u64;
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|error| format!("GET {url}: reading the body: {error}"))?;
            if read == 0 {
                break;
            }
            sha256.update(&buffer[..read]);
            md5.update(&buffer[..read]);
            size += read as u64;
        }
        if size == 0 {
            return Err(format!("GET {url}: the body is empty"));
        }
        if declared != Some(size) {
            return Err(format!(
                "GET {url}: read {size} bytes, but content-length is {declared:?}"
            ));
        }
        Ok(Download {
            sha256: hex(&sha256.finalize()),
            md5_base64: base64(&md5.finalize()),
            size,
            goog_md5,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Standard padded base64, the encoding GCS uses for `x-goog-hash`.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let triple = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(triple[0]) << 16 | u32::from(triple[1]) << 8 | u32::from(triple[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * index) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The UTC calendar date of `now`, `YYYY-MM-DD`.
fn utc_date(now: SystemTime) -> Result<String, Vec<String>> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| vec!["manifest: the system clock is before 1970".to_owned()])?
        .as_secs();
    // Civil-from-days over the proleptic Gregorian calendar.
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}
