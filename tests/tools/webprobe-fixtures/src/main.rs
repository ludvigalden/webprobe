//! Runs the committed `vet` fixture suite against a built `webprobe`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some((mode, rest)) = words.split_first()
        && mode == "__cdpstub"
    {
        return webprobe_fixtures::cdpstub::main(
            rest.first().map(String::as_str).unwrap_or_default(),
            &rest[rest.len().min(1)..],
        );
    }
    webprobe_fixtures::run()
}
