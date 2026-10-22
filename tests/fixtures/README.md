# Fixtures

`vet/` is the fixture suite for `webprobe vet`. Each category directory
holds documents and an `expect.txt`. One line per case gives the exit
code and the diagnostic codes, compared as a set; `-` means none:

```
case                exit  codes                options
tol.kdl              2    tol-without-approx
minimal.kdl          0    -                    stdout="class light (declared)"
```

The options are:

- `root=<dir>` sets the `--root` the document is vetted under (the
  default is the manifest's directory); `root=none` passes no flag.
- `doc=<file>` names the document fed on stdin when the case id is not
  a file.
- `stdin-size=<n>` pads stdin to `n` bytes.
- `state=file|runs-file|unset` breaks the state directory before the
  run.
- `runs=<n>` sets how many run directories must exist afterwards.
- `args="…"` replaces the command line.
- `stdout=` and `stderr=` give text the stream must contain.
- `defect=<name>` marks a case that asserts today's refusal under a
  known upstream defect listed in `defects.txt`.

`coverage.txt` maps every plan refusal code to a fixture that shows
it. `via=<code>` marks a code that an earlier stage always reports
first.

Run the suite against a built binary from the repository root:

```sh
cargo build -p webprobe
cargo run -p webprobe-fixtures -- --binary target/debug/webprobe
```

The run fails in any of these cases:

- a case's exit code or code set differs from its expectation;
- the selection holds zero cases;
- a refusal code has no fixture;
- a document is listed in no `expect.txt`;
- a run leaves files behind.

Each case runs in its own scratch directory, with an empty environment
and no network or browser.
