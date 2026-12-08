//! `webprobe schema`: print or write the document schema this build
//! carries, so a host can pin it, vet against it, or compare it with
//! another build's. It reads no ledger, no browser and no network, and
//! writes nothing but the files `--out` names. Exactly one of the three
//! modes is given; none is a usage error, never a default.
//!
//! The digest is the one `webprobe_vet::schema::digest` computes, the
//! value `hello.schema`, `capabilities` and `--version --json` state.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args};
use serde_json::{Value, json};
use webprobe_report::Exit;
use webprobe_vet::schema::{SCHEMA, VERSION, digest};

use crate::Failure;

#[derive(Args)]
#[command(group(ArgGroup::new("mode").required(true).multiple(false)
    .args(["list", "out", "digest"])))]
pub(crate) struct SchemaArgs {
    /// Print the schema's file names, its version and its tree digest
    #[arg(long)]
    list: bool,
    /// Write the schema's files into DIR, which must not exist or must
    /// be empty; a file is never overwritten
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// Print the tree digest alone: `sha256:<hex>`, as `kdlith sources`
    /// computes it over the written-out files
    #[arg(long)]
    digest: bool,
    /// Print one JSON object instead of lines
    #[arg(long)]
    json: bool,
}

pub(crate) fn schema(args: SchemaArgs) -> Exit {
    match run(&args) {
        Ok(()) => Exit::Pass,
        Err(failure) => {
            eprintln!("webprobe: schema: {}", failure.message);
            failure.exit
        }
    }
}

fn run(args: &SchemaArgs) -> Result<(), Failure> {
    let written = match &args.out {
        Some(dir) => Some(write_out(dir)?),
        None => None,
    };
    let text = if args.json {
        let mut object = json!({
            "schema_version": VERSION,
            "schema_digest": digest(),
        });
        if !args.digest {
            object["files"] = Value::Array(
                SCHEMA
                    .iter()
                    .map(|(name, text)| {
                        json!({
                            "name": name,
                            "bytes": text.len(),
                            "sha256": webprobe_vet::sha256(text.as_bytes()),
                        })
                    })
                    .collect(),
            );
        }
        if let Some(dir) = &written {
            object["out"] = json!(dir.display().to_string());
        }
        format!("{object}\n")
    } else if args.digest {
        format!("{}\n", digest())
    } else {
        let mut lines = vec![format!(
            "schema webprobe version {VERSION} digest {}",
            digest()
        )];
        lines.extend(SCHEMA.iter().map(|(name, _)| (*name).to_owned()));
        if let Some(dir) = &written {
            lines.push(format!("wrote {} files to {}", SCHEMA.len(), dir.display()));
        }
        format!("{}\n", lines.join("\n"))
    };
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|error| Failure::infra(format!("stdout: {error}")))
}

/// Write the files into `dir`, creating it when absent. A directory
/// that holds anything, or a path that is no directory, is refused
/// before a byte is written; a file is created exclusively, and a
/// failure part-way removes what this call wrote.
fn write_out(dir: &Path) -> Result<PathBuf, Failure> {
    let existed = match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {
            let mut entries = fs::read_dir(dir)
                .map_err(|error| Failure::infra(format!("{}: {error}", dir.display())))?;
            if entries.next().is_some() {
                return Err(Failure::usage(format!(
                    "--out {}: the directory is not empty",
                    dir.display()
                )));
            }
            true
        }
        Ok(_) => {
            return Err(Failure::usage(format!(
                "--out {}: the path exists and is not a directory",
                dir.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Failure::infra(format!("{}: {error}", dir.display())));
        }
    };
    if !existed {
        fs::create_dir_all(dir)
            .map_err(|error| Failure::infra(format!("{}: {error}", dir.display())))?;
    }
    let mut made: Vec<PathBuf> = Vec::new();
    let written = SCHEMA.iter().try_for_each(|(name, text)| {
        let file = dir.join(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .and_then(|mut handle| {
                made.push(file.clone());
                handle.write_all(text.as_bytes())?;
                handle.sync_all()
            })
            .map_err(|error| Failure::infra(format!("{}: {error}", file.display())))
    });
    if let Err(failure) = written {
        for file in &made {
            let _ = fs::remove_file(file);
        }
        if !existed {
            let _ = fs::remove_dir(dir);
        }
        return Err(failure);
    }
    Ok(dir.to_path_buf())
}
