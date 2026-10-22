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

`report/` is the fixture suite for the report crate's exit computation.
No verb reaches exits 1, 3 and 5 until documents run, so each case is
an outcome script replayed by `tests/tools/webprobe-report-replay`, a
test tool that never ships: it builds one run from the script, computes
its verdict with the same functions the binary uses, and exits with
the verdict's code. A script holds one entry per line:

```
step <status> <check|-> [<code>] [cell=N] [cause=C] [ms=N] [as=NAME] [path=P]
elision duration-wait <ms> reason=R     # declared on the step above
elision optional-miss <code>
elision eval [init-script] reason=R
cell run|bail|infra <key=value>...      # cells are numbered from 0
limit <limitation> | limit each-truncated <items>
usage | refused | infra <code> | interrupted <code> | leak <hits>
```

A status is `ok`, `FAIL`, `warn`, `error` or `not-run`; a not-run
`cause` is `branch`, `aborted-page` or `bail`. Besides the verdict, the
replay prints the summary counters: `sites`, `not-run` by cause,
`duration waits: N (Σ ms)`, `optional misses: N`, `eval uses: N
(init-script M)`, `matrix cells skipped: N of M`, the declared `limits`,
one `elision` line per declared elision, one `cell` line per cell with
its per-cell vacuity, and `suspect-zero-duration` for each flagged
record.

A script whose records contradict themselves (a bail skip with no
earlier failure, an infra skip without an infrastructure failure, an
optional miss on a step that missed nothing, a step code of the wrong
class) is refused: the replay prints no verdict, persists nothing,
names the contradiction on stderr and exits 125.

The sets are `precedence/` (every exit row and every ordered pair of
the eight condition classes), `absent-target/`, `example-c/`,
`vacuity/`, `elisions/` and `cells/`. Their `expect.txt` rows read
`case exit cause [options]`, where `cause` is the code behind the
winning condition or `-`. Options `sites=`, `not-run=`, `waits=`,
`optional=`, `eval=`, `skipped=` and `limits=` must equal the text
after that summary line's label; `stdout=` is a substring; `suspect=`
lists the flagged event numbers or `-`; a case expecting 125 names its
`stderr=` reason. In `elisions/` every `with-<class>` case has a
`without-<class>` partner with the same exit and cause, and every
elision class has such a pair. Every
exit is transcribed by hand from the precedence order
`6 > 2 > 130/143 > 4 > 3 > 1 > 5 > 0` and never taken from a run.
Precedence rows carry `row=<code>` or `pair=<higher>><lower>`.

`report/reachability.txt` gives every exit row and every pair exactly
one state: `binary` with the vet case that proves it through
`webprobe`, `report` with the work that will prove it through the
binary, or `declared-unconstructible` with the reason the two
conditions cannot meet in one real run.

Run both suites from the repository root, giving the built binaries:

```sh
cargo build -p webprobe -p webprobe-report-replay
cargo run -p webprobe-fixtures -- \
  --binary "${CARGO_TARGET_DIR:-target}/debug/webprobe" \
  --replay "${CARGO_TARGET_DIR:-target}/debug/webprobe-report-replay"
```

The run fails in any of these cases:

- a case's exit code, code set or cause differs from its expectation;
- the selection holds zero cases, or a report set holds none;
- a refusal code has no fixture;
- a document or outcome script is listed in no `expect.txt`;
- a reachability row or pair is missing, listed twice or unclassified,
  or disagrees with its precedence case or vet case;
- an Example C variant expects exit 0;
- a case that skips a matrix cell expects exit 0 or 5;
- an elision pair disagrees, a `with-` case has no partner, or an
  elision class has no pair;
- a run leaves files behind.

Each case runs in its own scratch directory, with an empty environment
and no network or browser.
