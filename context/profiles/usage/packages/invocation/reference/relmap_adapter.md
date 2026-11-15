# Reporting runs to relmap

`webprobe-relmap-adapter` lets relmap run webprobe documents as test
cases: one document is one case. It is a second binary in the webprobe
workspace, at `tools/webprobe-relmap-adapter`; it is not in the release
archive, so a consumer builds it from a checkout
(`cargo build --release -p webprobe-relmap-adapter`). It judges
nothing: webprobe's verdict decides the case, and the adapter restates
it in the records relmap reads.

## `records`

```sh
webprobe run --format ndjson < landing.kdl > stream
webprobe-relmap-adapter records --case landing.kdl --exit $? < stream
```

`records` reads one `webprobe run --format ndjson` stream on stdin and
writes JSON lines on stdout: at most one `case` record, then an `end`
record.

- `--case ID` (required) is the id the case is reported under. webprobe
  puts the document's name in no record, so the caller supplies it.
- `--exit CODE` (optional) is the exit status of the run that wrote the
  stream. A verdict that names another code is refused. Without it the
  verdict's own `exit_code` decides.

```json
{"type":"case","id":"landing.kdl","status":"failed","duration_ms":1841,"checks":2,"detail":"fail (step 3)","sub":[{"name":"page/text:5","status":"passed"},{"name":"page/expect:6","status":"failed"},{"name":"page/expect:7","status":"passed"}]}
{"type":"end","dispatched":1,"terminal":1}
```

The case's status follows the verdict's exit code:

| Exit     | Status    | Reason                                                                |
| -------- | --------- | --------------------------------------------------------------------- |
| 0        | `passed`  | none                                                                  |
| 1        | `failed`  | none                                                                  |
| 2        | `errored` | `invalid`                                                             |
| 3        | `errored` | `error`                                                               |
| 4        | `errored` | the verdict's code, such as `lease-timeout`; `infra` when it has none |
| 5        | `errored` | `vacuous`                                                             |
| 6        | `errored` | `usage`, when the usage error was found after the document was read   |
| 130, 143 | no record | the run judged nothing                                                |

A stream with no verdict record (an interrupted run prints none, and so
does a command line refused before the document was read) also yields
no `case` record: `end` then reads `"terminal":0`, and a note on stderr
says so. The adapter still exits 0, since the stream was read
faithfully; relmap accounts for the missing case.

The other fields of the `case` record:

- `checks` is the summary's count of executed checks, and
  `duration_ms` its wall time; both are absent when the verdict has no
  summary (a refused document, a failure before the run).
- `detail` is the verdict's `reason`, on every status but `passed`.
- `evidence` holds the summary's `artifact_dir` when the verdict names
  one.
- `sub` has one entry per `step` record in the stream, in order, so
  `--level` decides how many there are. An entry is named by the
  step's `path`; a refusal has no path and is named
  `<source>:<line>:<column>`. A name that repeats (a guard firing twice
  at one path) gets `#2`, `#3` and so on. The status is `passed` for
  `ok` and `warn`, `failed` for `FAIL`, `errored` for `error` and
  `not-run` for `not-run`; `reason` is the step's code (`warn` for a
  warn without one), or for `not-run` its cause (`branch`,
  `aborted-page`, `bail`).

Records of every other type (`class`, `queue`, `lease`, `flow` and the
rest) judge nothing and are skipped, as are keys the adapter does not
know. A stream it cannot read as one run is refused: it exits 2, says
why on stderr and prints nothing, so no verdict is ever invented. That
covers a line that is not a JSON object or names no `type`, another
`schemaVersion`, a second verdict, a step after the verdict, a verdict
without an `exit_code` or with one outside the exit table, an unknown
step status, an `--exit` that disagrees with the verdict, and a
verdict that passes while it counts no executed check or while one of
its steps is `FAIL` or `error`. The last rule refuses a `webprobe vet`
stream: its pass executed nothing.

## `ready`

```sh
webprobe-relmap-adapter ready --class full
```

`ready` answers whether the browser a class runs on is installed,
without leasing or launching anything. It runs
`webprobe doctor --format json` and reads one check from the answer:
`current:chromium` for `--class full`, `current:lightpanda` for
`--class light`. Doctor's own exit cannot answer for one class, because
it is 4 when any check fails, another class's included.

| Exit | Meaning                                                                      |
| ---- | ---------------------------------------------------------------------------- |
| 0    | the check is `ok`; one line on stdout repeats it                             |
| 1    | the check is `fail` or `limited`; stderr carries its code and reason         |
| 4    | doctor could not be run, printed no JSON document, or reported no such check |
| 6    | the command line was wrong                                                   |

The webprobe it asks is `--webprobe PATH`, then `WEBPROBE_BINARY_PATH`,
then `webprobe` on `PATH`; a given path that cannot be run is exit 4,
never a fall back to the next source. An override
(`WEBPROBE_BROWSER_PATH`, `WEBPROBE_LIGHT_BINARY`) in the environment
counts as doctor counts it. Doctor does not check cgroup delegation or
whether a lease can be granted, so a ready class can still end a run
with exit 4.
