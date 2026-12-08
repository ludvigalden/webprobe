//! Run the library cases of the directory the process starts in and
//! print one line per case; see the library for the line.
//!
//! `webprobe-vet-cases [--dir DIR] [--expect GOLDEN]`: with a golden, each line is
//! compared with the golden's and the run prints `pass NAME` or
//! `FAIL NAME …` for each case; without, the lines themselves are
//! printed, which is how the golden is written. The exit is 0 when
//! every case passed, 1 when one did not and 3 on a fault.
//!
//! The directory is `--dir`, else the process's own. On WASI the
//! standard library's `current_dir` is `/` whatever `PWD` says, so the
//! program reads `PWD` itself, which the launcher sets to the preopened
//! directory; native, `current_dir` is the directory.

use std::collections::BTreeMap;
use std::process::ExitCode;

use webprobe_vet_cases::{observe, rows, target_fs};

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("webprobe-vet-cases: {error}");
            ExitCode::from(3)
        }
    }
}

fn run() -> Result<bool, String> {
    let mut args = std::env::args().skip(1);
    let mut expect = None;
    let mut dir = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--expect" => {
                expect = Some(args.next().ok_or("--expect needs a file")?);
            }
            "--dir" => {
                dir = Some(args.next().ok_or("--dir needs a directory")?);
            }
            other => return Err(format!("{other}: unknown argument")),
        }
    }
    let root = match dir {
        Some(dir) => std::fs::canonicalize(&dir).map_err(|error| format!("{dir}: {error}"))?,
        None => start_dir()?,
    };
    let manifest = std::fs::read_to_string(root.join("expect.txt"))
        .map_err(|error| format!("{}/expect.txt: {error}", root.display()))?;
    let mut lines = Vec::new();
    for row in rows(&manifest)? {
        let observation = observe(&root, &row.id, &|key| row.option(key), target_fs())?;
        lines.push((row.id.clone(), observation.line(&row.id, &root)));
    }
    let Some(expect) = expect else {
        for (_, line) in &lines {
            println!("{line}");
        }
        return Ok(true);
    };
    let golden = std::fs::read_to_string(&expect).map_err(|error| format!("{expect}: {error}"))?;
    let golden: BTreeMap<&str, &str> = golden
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .filter_map(|line| line.split_once(' ').map(|(id, _)| (id, line)))
        .collect();
    let mut ok = true;
    for (id, line) in &lines {
        match golden.get(id.as_str()) {
            Some(want) if want == line => println!("pass  wasi-library/{id}"),
            Some(want) => {
                ok = false;
                println!("FAIL  wasi-library/{id}  got `{line}`, want `{want}`");
            }
            None => {
                ok = false;
                println!("FAIL  wasi-library/{id}  the golden has no line for it");
            }
        }
    }
    for id in golden.keys() {
        if !lines.iter().any(|(case, _)| case == id) {
            ok = false;
            println!("FAIL  wasi-library/{id}  the golden names a case the manifest lacks");
        }
    }
    Ok(ok)
}

/// The directory the process starts in: `PWD` on WASI, where the
/// launcher sets it to the preopened directory, else `current_dir`.
fn start_dir() -> Result<std::path::PathBuf, String> {
    if cfg!(target_os = "wasi") {
        return std::env::var_os("PWD")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                "PWD is not set: the launcher sets it to the preopened directory".to_owned()
            });
    }
    std::env::current_dir().map_err(|error| format!("current directory: {error}"))
}
