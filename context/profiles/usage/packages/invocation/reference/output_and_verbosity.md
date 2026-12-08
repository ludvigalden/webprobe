# Output and verbosity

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
- **`agent`**: one compact line per step on stdout — path, label,
  verdict, duration — and one final summary JSON object that closes
  the stream:

  ```text
  page:main/3   primary button ok 12ms
  page:main/4   button height FAIL 5ms :: 40 ge 44 :: artifact=/…/artifacts/page-main-4.png
  {"schemaVersion":1,"code":1,"exit":"fail","reason":"fail (step 4)",…}
  ```

  A FAIL or error line carries its code, the actual and expected
  operands and any artifact paths inline, so one read of stdout
  replaces a diagnosis round. The summary object carries the exit code,
  the check counts, one entry per failing step (with its expected and
  actual operands and artifacts), the run and queue durations, and the
  artifact paths. Queue, lease and other note lines go to stderr, so
  stdout is only step lines and the summary object. Redaction holds as
  in every encoding.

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

### Flow events

A `flow` event marks where the walk went. It carries no status, judges
nothing, and is one line in every encoding (`type: flow` plus a
`message`):

- `branch taken: if|else [<label>] (line N)` — which side of an `if`
  ran;
- `loop each[i] of n`, `loop repeat[i] of n` or
  `loop retry[i] of max` `(line N)` — one per iteration, before it
  runs;
- `cell <label>/{axis=value …}` — one per matrix cell, before it runs;
- `include enter: <alias.fragment> [as=<name>] [inputs=<a,b>] (line N)`
  before an `include` runs its fragment, and
  `include exit: <alias.fragment> (line N)` once it is done, whatever
  the outcome. The enter event names the inputs and never their values.

Under `webprobe session` they stream between a command's `accepted` and
its `result`, filtered by the init level like steps.

## The step record

Every step produces one record with the same fields in every encoding;
a multi-key `press` produces one record per key (see
`document_anatomy.md`).
The fields include a stable step path (for example `page:main/3.2`,
with loop, matrix-cell, fragment and per-key segments), the source line, the
node name, the label, the status (`ok`, `FAIL`, `warn`, `error` or
`not-run`), a named code for anything other than `ok`, the observed and
expected values, the capture, declared elisions, artifact paths with
their digests, the duration, and the resolved class.

The run summary comes last. It carries the exit code and which
condition decided it, the class and its source, check counts (sites,
executed, ok, FAIL, warn, error, not run), the document's `purpose`
(`check` or `extract`) and `captures_executed`, the four elision counters,
declared limitations, wall time and queue time, the lease, the
artifact directory and the input digest. Under `purpose extract` the
text summary also carries a `captures: <n> executed; purpose extract`
line. The JSON summary carries `purpose` and `counts.captures_executed`
in every run, and `run.json` carries `purpose` (null until the plan
accepts the document) and `captures_executed` at its top level.
`captures_executed` counts executions: a capture inside a loop counts
once per iteration.

## Captures

Every capture of a run is listed in the summary's `captures` array, in
step order, and again in the run tree's `captures.ndjson` (one element
per line, empty when the run captured nothing). An element is
`{name, kind, step, seq, rel, sha256, bytes, inline, media_type,
secret}`: `rel` and `sha256` name the saved file (`captures/NNNN-name.ext`
under the run tree) and are `null` for an inline capture, whose redacted
value is `inline`; `bytes` is the length of the canonical encoding
(`media_type` says which). A secret capture lists the length of its
`«secret:<name>»` marker and is never a file. A file the end-of-run
read-back found a secret in is deleted and listed with `rel`, `sha256`
and `inline` all `null`. Under `webprobe session` each command's
`result` carries its own `captures`, the steps prefixed `cmd:<id>/` and
`seq` counted within the command; `init.capture_storage`
(`{"mode":"inline"|"artifacts","min_bytes":N}`) sets the storage and
`hello.max_inline_capture_bytes` states the 1 MiB inline ceiling.

A saved capture's step record carries a short preview in `observed`
(at most 512 bytes, cut at a character boundary) with
`observed_truncated: true` when it was cut; text output prints it as
`… [captures/0001-page.html 5242880 bytes]`. The value itself is the
file, so a record stays small however large the page. An artifact entry
carries `kind`, `path`, `rel`, `sha256`, `bytes` and, where known,
`media_type`; a `download` artifact adds `url` and `suggested_name`
(null on the light class, which gets no download events). `webprobe
diff` compares saved captures by sha256 and prints
`capture sha256 A -> B` for a changed one.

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
print redacted operands. There is no flag that reveals them. A secret
shorter than 4 bytes is refused rather than redacted (see
`document_anatomy.md`), since scrubbing it would shred every line.

After a run that bound a secret, every text artifact is scanned again
for the secret's literal and encoded forms. A hit fails the run with
exit 1, and the artifact is withheld. Screenshots and downloads cannot
be scanned that way, and the summary says so whenever a secret was
bound.
