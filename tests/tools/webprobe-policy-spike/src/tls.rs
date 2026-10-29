//! Throwaway TLS material and the loopback server that demands a client
//! certificate. Everything is generated into the run's scratch and
//! removed with it; no key is ever committed.

use std::fs::{self, File};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const OPENSSL: &str = "/usr/bin/openssl";
const CERTUTIL: &str = "/usr/bin/certutil";
const PK12UTIL: &str = "/usr/bin/pk12util";
pub(crate) const STRACE: &str = "/usr/bin/strace";
pub(crate) const CLIENT_CN: &str = "spike-client";
const READY_TIMEOUT_MS: u64 = 10_000;

pub(crate) fn require_tools() -> Result<(), String> {
    let missing: Vec<&str> = [OPENSSL, CERTUTIL, PK12UTIL, STRACE]
        .into_iter()
        .filter(|tool| !Path::new(tool).is_file())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "tools-missing: {} (packages openssl, libnss3-tools, strace)",
            missing.join(", ")
        ))
    }
}

pub(crate) struct Material {
    pki: PathBuf,
    /// The browser's HOME; its `.pki/nssdb` holds the CA as a trust
    /// anchor and the client certificate with its key.
    pub(crate) home: PathBuf,
    log: Vec<String>,
}

impl Material {
    pub(crate) fn generate(scratch: &Path) -> Result<Self, String> {
        let pki = scratch.join("pki");
        let home = scratch.join("home");
        let nssdb = home.join(".pki/nssdb");
        for dir in [&pki, &nssdb] {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let p = |name: &str| pki.join(name).to_string_lossy().into_owned();
        let db = format!("sql:{}", nssdb.display());
        fs::write(
            pki.join("server.ext"),
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(pki.join("client.ext"), "extendedKeyUsage=clientAuth\n")
            .map_err(|e| e.to_string())?;
        let ec = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let steps: Vec<(&str, Vec<String>)> = vec![
            (
                OPENSSL,
                args(
                    &["req", "-x509"],
                    &ec,
                    &[
                        "-keyout",
                        &p("ca.key"),
                        "-out",
                        &p("ca.pem"),
                        "-days",
                        "1",
                        "-subj",
                        "/CN=spike-ca",
                    ],
                ),
            ),
            (
                OPENSSL,
                args(
                    &["req"],
                    &ec,
                    &[
                        "-keyout",
                        &p("server.key"),
                        "-out",
                        &p("server.csr"),
                        "-subj",
                        "/CN=127.0.0.1",
                    ],
                ),
            ),
            (
                OPENSSL,
                args(
                    &[
                        "x509",
                        "-req",
                        "-in",
                        &p("server.csr"),
                        "-CA",
                        &p("ca.pem"),
                        "-CAkey",
                        &p("ca.key"),
                        "-CAcreateserial",
                        "-out",
                        &p("server.pem"),
                        "-days",
                        "1",
                        "-extfile",
                        &p("server.ext"),
                    ],
                    &[],
                    &[],
                ),
            ),
            (
                OPENSSL,
                args(
                    &["req"],
                    &ec,
                    &[
                        "-keyout",
                        &p("client.key"),
                        "-out",
                        &p("client.csr"),
                        "-subj",
                        &format!("/CN={CLIENT_CN}"),
                    ],
                ),
            ),
            (
                OPENSSL,
                args(
                    &[
                        "x509",
                        "-req",
                        "-in",
                        &p("client.csr"),
                        "-CA",
                        &p("ca.pem"),
                        "-CAkey",
                        &p("ca.key"),
                        "-CAcreateserial",
                        "-out",
                        &p("client.pem"),
                        "-days",
                        "1",
                        "-extfile",
                        &p("client.ext"),
                    ],
                    &[],
                    &[],
                ),
            ),
            (
                OPENSSL,
                args(
                    &[
                        "pkcs12",
                        "-export",
                        "-in",
                        &p("client.pem"),
                        "-inkey",
                        &p("client.key"),
                        "-out",
                        &p("client.p12"),
                        "-passout",
                        "pass:",
                        "-name",
                        CLIENT_CN,
                    ],
                    &[],
                    &[],
                ),
            ),
            (
                CERTUTIL,
                args(&["-N", "-d", &db, "--empty-password"], &[], &[]),
            ),
            (
                CERTUTIL,
                args(
                    &[
                        "-A",
                        "-d",
                        &db,
                        "-n",
                        "spike-ca",
                        "-t",
                        "CT,C,C",
                        "-i",
                        &p("ca.pem"),
                    ],
                    &[],
                    &[],
                ),
            ),
            (
                PK12UTIL,
                args(
                    &["-i", &p("client.p12"), "-d", &db, "-W", "", "-K", ""],
                    &[],
                    &[],
                ),
            ),
            (CERTUTIL, args(&["-L", "-d", &db], &[], &[])),
        ];
        let mut log = Vec::new();
        for (tool, argv) in steps {
            let out = Command::new(tool)
                .args(&argv)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &home)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("{tool}: {e}"))?;
            let shown = argv.first().map_or("", String::as_str);
            let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            log.push(format!(
                "{tool} {shown} ... -> {}{}",
                out.status,
                if tool == CERTUTIL && shown == "-L" {
                    format!("\n{text}")
                } else {
                    String::new()
                }
            ));
            if !out.status.success() {
                return Err(format!(
                    "{tool} {argv:?} exited {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        Ok(Self { pki, home, log })
    }

    pub(crate) fn describe(&self) -> String {
        self.log.join("\n")
    }
}

fn args(head: &[&str], middle: &[&str], tail: &[&str]) -> Vec<String> {
    head.iter()
        .chain(middle)
        .chain(tail)
        .map(|s| (*s).to_owned())
        .collect()
}

/// `openssl s_server -Verify 1 -verify_return_error`: the handshake
/// fails unless the client presents a certificate the CA signed.
pub(crate) struct Server {
    child: Child,
    log: PathBuf,
    pub(crate) port: u16,
    pub(crate) command: String,
}

impl Server {
    pub(crate) fn start(material: &Material, log: &Path) -> Result<Self, String> {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .map_err(|e| format!("a loopback port: {e}"))?;
        let p = |name: &str| material.pki.join(name).to_string_lossy().into_owned();
        let argv = vec![
            "s_server".to_owned(),
            "-accept".to_owned(),
            format!("127.0.0.1:{port}"),
            "-cert".to_owned(),
            p("server.pem"),
            "-key".to_owned(),
            p("server.key"),
            "-CAfile".to_owned(),
            p("ca.pem"),
            "-Verify".to_owned(),
            "1".to_owned(),
            "-verify_return_error".to_owned(),
            "-www".to_owned(),
        ];
        let file = File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
        let err = file.try_clone().map_err(|e| e.to_string())?;
        let child = Command::new(OPENSSL)
            .args(&argv)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(file)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("{OPENSSL} s_server: {e}"))?;
        let mut server = Self {
            child,
            log: log.to_path_buf(),
            port,
            command: format!("{OPENSSL} {}", argv.join(" ")),
        };
        // Ready once it says ACCEPT; a probe connection would itself
        // land in the log as a failed handshake.
        let started = Instant::now();
        loop {
            if server.log()?.contains("ACCEPT") {
                return Ok(server);
            }
            if let Ok(Some(status)) = server.child.try_wait() {
                return Err(format!("s_server exited {status}: {}", server.log()?));
            }
            if started.elapsed() > Duration::from_millis(READY_TIMEOUT_MS) {
                let _ = server.child.kill();
                let _ = server.child.wait();
                return Err(format!("s_server not ready within {READY_TIMEOUT_MS} ms"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn log(&self) -> Result<String, String> {
        fs::read(&self.log)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| format!("{}: {e}", self.log.display()))
    }

    pub(crate) fn stop(mut self) -> Result<(), String> {
        let _ = self.child.kill();
        self.child
            .wait()
            .map(|_| ())
            .map_err(|e| format!("s_server: {e}"))
    }
}

/// The server verified a client certificate with the client CN.
pub(crate) fn presented(log: &str) -> bool {
    log.contains(&format!("CN = {CLIENT_CN}")) && !log.contains("did not return a certificate")
}

/// How the server saw a handshake that carried no client certificate:
/// `None` when a certificate was presented or nothing reached it.
pub(crate) fn refusal(log: &str) -> Option<&'static str> {
    if presented(log) {
        None
    } else if log.contains("peer did not return a certificate") {
        Some("refused: the client sent no certificate (peer did not return a certificate)")
    } else if log.contains("unexpected eof while reading") {
        Some(
            "never completed: the client stopped mid-handshake after the certificate request \
             and sent no certificate (unexpected eof)",
        )
    } else {
        None
    }
}
