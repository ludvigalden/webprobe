# Output and verbosity (draft spec)

Two independent settings. The **encoding** decides how events are
written; the **level** decides which events are written. Any encoding
works with any level. Both come from the command line only.

## Encodings (`--format`)

- **`text`** (default): one line per reporting step, then the verdict.

  ```text
  ok    page:main/3   primary button :: rgb(31, 95, 153)
  FAIL  page:main/4   button at least 44px :: 40 ge 44 [width=320]
  warn  page:main/1   remove css=#banner :: locator-zero (optional; elided)
  ·     page:main/2   title = "Welcome"
  verdict: exit 1 fail — checks 2 executed / 2 sites
  elisions: optional misses 1; duration waits 0; eval uses 0; matrix cells skipped 0
  ```

  Matrix runs suffix each line with the cell, for example
  `[width=320 scheme=dark]`. Queue progress goes to stderr.

- **`ndjson`**: one JSON object per event on stdout, including queue
  and lease events.
- **`json`**: one document at the end of the run with the summary and
  every retained step record. Use it when a program wants a single
  parse.

## Levels (`--level`)

| Level             | Writes                                                                                                                                                          |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `quiet`           | the verdict and every FAIL and error                                                                                                                            |
| `steps` (default) | quiet, plus every reporting step (checks, captures, `print`, screenshots, warnings), branch and loop boundaries, the resolved class, and queue and lease events |
| `trace`           | steps, plus every step record (successful actions, waits with durations), locator match counts and network events                                               |
| `debug`           | trace, plus the page console, browser protocol traffic and driver internals                                                                                     |

The run directory always receives the `trace` event set and the final
`result.json`, whatever the level, so a `quiet` run still leaves full
evidence (see `cli_invocation.md`).

## The step record

Every step produces one record with the same fields in every encoding.
The fields include a stable step path (for example `page:main/3.2`,
with loop, matrix-cell and fragment segments), the source line, the
node name, the label, the status (`ok`, `FAIL`, `warn`, `error` or
`not-run`), a named code for anything other than `ok`, the observed and
expected values, the capture, declared elisions, artifact paths with
their digests, the duration, and the resolved class.

The run summary comes last. It carries the exit code and which
condition decided it, the class and its source, check counts (sites,
executed, ok, FAIL, warn, error, not run), the four elision counters,
declared limitations, wall time and queue time, the lease, the
artifact directory and the input digest.

## `show=`

`show=` on a capturing step controls only how that capture's value
prints in `text` output: `value` (one line), `json`, `table` (a list of
records), `path` (a screenshot or download path) or `none` (the label
without the value). It never decides whether an event is written, and
`ndjson` and `json` always carry the value.

## Secrets

Secret values are captures marked `secret=#true`, secret params and
`let` bindings, `env` reads, provider results marked secret, and every
value derived from one. All output passes through one funnel that
redacts secrets before encoding, so redaction holds in every encoding,
at every level, and in every text artifact. Redacted values print as
`«secret:<name>»`; comparisons on secrets run on the real values and
print redacted operands. There is no flag that reveals them.

After a run that bound a secret, every text artifact is scanned again
for the secret's literal and encoded forms. A hit fails the run with
exit 1, and the artifact is withheld. Screenshots and downloads cannot
be scanned that way, and the summary says so whenever a secret was
bound.
