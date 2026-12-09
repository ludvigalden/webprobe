//! Run the library cases of the directory the process starts in and
//! print one line per case; see the library for the line.
//!
//! `webprobe-vet-cases [--dir DIR] [--expect GOLDEN] [--timing]`: with a golden, each line is
//! compared with the golden's and the run prints `pass NAME` or
//! `FAIL NAME …` for each case; without, the lines themselves are
//! printed, which is how the golden is written. The exit is 0 when
//! every case passed, 1 when one did not and 3 on a fault.
//!
//! `webprobe-vet-cases --corpus DIR [--compat DIR] [--expect GOLDEN]` runs
//! the whole vet corpus instead (see `webprobe_vet_cases::corpus`): the
//! manifests under DIR, and COMPAT's as the `accept` category. Without
//! a golden it prints the observations, one line per row, an elided row
//! as `NAME ELIDED reason`: that is how the golden is written. With a
//! golden it prints `case NAME ok|FAIL|ELIDED …` per row and a count
//! line; a row passes when its line is the golden's and the (exit,
//! codes) the golden holds for it is what the row's manifest says the
//! binary returns.
//!
//! `--timing` prints the milliseconds the schema compile and each vet took, as
//! `TIMING name ms` lines on stderr, for the cold-start measurement.
//!
//! The directory is `--dir`, else the process's own. On WASI the
//! standard library's `current_dir` is `/` whatever `PWD` says, so the
//! program reads `PWD` itself, which the launcher sets to the preopened
//! directory; native, `current_dir` is the directory.

use std::collections::BTreeMap;
use std::process::ExitCode;

use webprobe_vet_cases::{corpus, observe, rows, target_fs};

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
    let mut corpus_dir = None;
    let mut timing = false;
    let mut compat = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--expect" => {
                expect = Some(args.next().ok_or("--expect needs a file")?);
            }
            "--dir" => {
                dir = Some(args.next().ok_or("--dir needs a directory")?);
            }
            "--timing" => timing = true,
            "--corpus" => {
                corpus_dir = Some(args.next().ok_or("--corpus needs a directory")?);
            }
            "--compat" => {
                compat = Some(args.next().ok_or("--compat needs a directory")?);
            }
            other => return Err(format!("{other}: unknown argument")),
        }
    }
    if let Some(corpus_dir) = corpus_dir {
        return run_corpus(&corpus_dir, compat.as_deref(), expect.as_deref());
    }
    let root = match dir {
        Some(dir) => std::fs::canonicalize(&dir).map_err(|error| format!("{dir}: {error}"))?,
        None => start_dir()?,
    };
    let manifest = std::fs::read_to_string(root.join("expect.txt"))
        .map_err(|error| format!("{}/expect.txt: {error}", root.display()))?;
    let mut lines = Vec::new();
    if timing {
        let start = std::time::Instant::now();
        let _ = webprobe_vet::schema::Schema::builtin();
        eprintln!("TIMING schema_compile_ms {:.2}", ms(start));
    }
    for row in rows(&manifest)? {
        let start = std::time::Instant::now();
        let observation = observe(&root, &row.id, &|key| row.option(key), target_fs())?;
        if timing {
            eprintln!("TIMING vet_ms {:.2}", ms(start));
        }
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

/// Milliseconds since `start`.
fn ms(start: std::time::Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e3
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

/// The whole corpus: every row's observation, against the golden when
/// there is one.
fn run_corpus(dir: &str, compat: Option<&str>, expect: Option<&str>) -> Result<bool, String> {
    // The native filesystem answers natively; where `std` cannot
    // canonicalise (WASI) the runner follows links itself.
    let fs: &dyn webprobe_vet::HostFs = if cfg!(target_os = "wasi") {
        &corpus::LinkFs
    } else {
        webprobe_vet_cases::native_fs()
    };
    let canonical = |dir: &str| -> Result<std::path::PathBuf, String> {
        if cfg!(target_os = "wasi") {
            // `canonicalize` is not available there: the launcher's
            // preopens are absolute and hold no link on the way.
            Ok(webprobe_vet::lexical(std::path::Path::new(dir)))
        } else {
            std::fs::canonicalize(dir).map_err(|error| format!("{dir}: {error}"))
        }
    };
    let corpus_path = canonical(dir)?;
    let compat_path = compat.map(canonical).transpose()?;
    let rows = corpus::read_rows(&corpus_path, compat_path.as_deref())?;
    let mut observed = Vec::new();
    for row in &rows {
        let outcome = corpus::observe_row(row, fs)?;
        observed.push((row, outcome));
    }
    let Some(expect) = expect else {
        for (row, outcome) in &observed {
            match outcome {
                corpus::Outcome::Observed { line, .. } => println!("{line}"),
                corpus::Outcome::Elided(why) => println!("{} ELIDED {why}", row.name),
                corpus::Outcome::WasiRefuses { .. } => {
                    return Err(format!(
                        "{}: the golden is written by a native run, which has no WASI divergence",
                        row.name
                    ));
                }
            }
        }
        return Ok(true);
    };
    let golden = std::fs::read_to_string(expect).map_err(|error| format!("{expect}: {error}"))?;
    let mut lines: BTreeMap<&str, &str> = BTreeMap::new();
    for line in golden
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        if let Some((name, _)) = line.split_once(' ')
            && lines.insert(name, line).is_some()
        {
            return Err(format!("{expect}: two lines for {name}"));
        }
    }
    let golden = lines;
    let (mut passed, mut elided, mut failed) = (0, 0, 0);
    for (row, outcome) in &observed {
        let name = &row.name;
        let want = golden.get(name.as_str()).copied();
        let verdict = match (outcome, want) {
            (_, None) => Err("the golden has no line for it".to_owned()),
            (corpus::Outcome::WasiRefuses { line, exit, codes }, Some(want)) => {
                // The row asked for an execute bit this target cannot
                // read. The golden's line is the native one and must
                // still be the binary's pair. Where this target shows
                // the same line the row agrees; otherwise it is the
                // known divergence, and must be the native codes plus
                // `serve-command-missing`.
                let mut diverged: Vec<String> = Vec::new();
                let native = corpus::pair_of(want).filter(|(nexit, ncodes)| {
                    !want.contains(" ELIDED ")
                        && corpus::disagrees(row, *nexit, ncodes).is_none()
                        && {
                            diverged = ncodes.clone();
                            diverged.push("serve-command-missing".to_owned());
                            diverged.sort();
                            diverged.dedup();
                            true
                        }
                });
                match native {
                    Some((nexit, ncodes)) if want == line && *exit == nexit && *codes == ncodes => {
                        Ok(None)
                    }
                    Some(_) if *exit == 2 && *codes == diverged => Ok(Some(
                        "known divergence on WASI: no execute bit to read, so \
                         `serve command=` is refused there; the golden holds the native \
                         observation"
                            .to_owned(),
                    )),
                    _ => Err(format!(
                        "WASI shows exit {exit} codes [{}]; the golden line is not the \
                         native observation the binary agrees with, or is not it plus \
                         `serve-command-missing`",
                        codes.join(",")
                    )),
                }
            }
            (corpus::Outcome::Elided(why), Some(want)) => {
                let line = format!("{name} ELIDED {why}");
                if want == line {
                    Ok(Some(why.clone()))
                } else {
                    Err(format!("elided as `{why}`, the golden has `{want}`"))
                }
            }
            (corpus::Outcome::Observed { line, exit, codes }, Some(want)) => {
                if want != line {
                    Err(format!("got `{line}`, want `{want}`"))
                } else if let Some(why) = corpus::disagrees(row, *exit, codes) {
                    Err(why)
                } else if corpus::pair_of(want) != Some((*exit, codes.clone())) {
                    Err("the golden line does not hold the observed exit and codes".to_owned())
                } else {
                    Ok(None)
                }
            }
        };
        match verdict {
            Ok(None) => {
                passed += 1;
                println!("case {name} ok");
            }
            Ok(Some(why)) => {
                elided += 1;
                println!("case {name} ELIDED {why}");
            }
            Err(why) => {
                failed += 1;
                println!("case {name} FAIL {why}");
            }
        }
    }
    for name in golden.keys() {
        if !observed.iter().any(|(row, _)| row.name == *name) {
            failed += 1;
            println!("case {name} FAIL the golden names a row no manifest has");
        }
    }
    println!(
        "vet corpus: {} rows, {passed} passed, {failed} failed, {elided} elided",
        rows.len()
    );
    Ok(failed == 0)
}
