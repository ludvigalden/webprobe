//! The real-browser drive suite: every case leases a browser, drives it
//! over CDP, and witnesses the whole-scope teardown.

fn main() -> std::process::ExitCode {
    webprobe_drive::run()
}
