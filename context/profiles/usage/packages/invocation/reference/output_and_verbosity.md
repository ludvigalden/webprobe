# Output and verbosity

Two independent settings. The **encoding** decides how events are
written; the **level** decides which events are written. Any encoding
works with any level. Both come from the command line only.

## Encodings (`--format`)

- **`text`** (default): one line per reporting step, then the verdict.

  ```text
  warn   page/remove:6 remove :: locator-zero (optional; elided)
  ·      page/title:7 title = Welcome
  ok     page/expect:9 primary button :: rgb(31, 95, 153)
  FAIL   page/widths/{width=320}/expect:13 button at least 44px :: 40 ge 44
  verdict: exit 1 fail — checks 2 executed / 2 sites
  elisions: optional misses 1; duration waits 0; eval uses 0; matrix cells skipped 0
  ```

  The number at the end of a path is the step's line in the document, and
  the steps of a matrix carry their cell in it. Queue progress goes to stderr. The last
  line, `run: <folder>`, names the run's folder; `diff` and `runs pin`
  take its last part, the run id.

- **`ndjson`**: one JSON object per event on stdout, including queue
  and lease events.
- **`json`**: one document at the end of the run with the summary and
  every retained step record. Use it when a program wants a single
  parse.
- **`agent`**: one compact line per step on stdout — path, label,
  verdict, duration — and one final summary JSON object that closes
  the stream:

  ```text
  page/expect:9 primary button ok 12ms
  page/expect:13 button height FAIL 5ms :: 40 ge 44 :: artifact=/…/artifacts/page-main-4.png
  {"schemaVersion":1,"code":1,"exit":"fail","reason":"fail (step 4)",…}
  ```

  What a page writes never passes for a line of webprobe's: in the text
  encoding and in the step lines of this one, its lines past the first
  are indented, and its control and invisible characters are spelled out
  (`\u{1b}`). The JSON carries the text as it was.

  A FAIL or error line carries its code, the actual and expected
  operands and any artifact paths inline, so one read of stdout
  replaces a diagnosis round. The summary object carries the exit code
  (`code`; a named cause, `run-timeout` say, is `reason_code`),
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
| `trace`           | steps, plus every step record (successful actions, waits with durations)                                                                                        |
| `debug`           | the same as `trace` today; read the page's console with a `console` step and its requests with `har`                                                            |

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
The fields include a stable step path (for example `page/repeat[0]/expect:9`,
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
`seq` is the wire's own number for the step's event (unique across the session), or `null` for a step the level keeps off the wire, which is then identified by `step`, `name` and `rel`; `init.capture_storage`
(`{"mode":"inline"|"artifacts","min_bytes":N}`) sets the storage and
`hello.max_inline_capture_bytes` states the 1 MiB inline ceiling.

A secret bound by a later command can match a file an earlier command
saved. The read-back after that command deletes the file, nulls its
`rel`, `sha256` and `inline` in the session's manifest, `captures.ndjson`
and the recorded events, and lists it in that command's `result` as
`withheld: ["captures/NNNN-name.ext", …]` (every `run` result carries the
field, empty when nothing was withheld). The earlier `result` and `step`
lines were already sent and cannot be recalled: they keep naming the
file. A read-back that cannot read the directory or a file, or cannot
delete a hit, fails by name (`persistence-failed`) instead of passing.
Every `result` carries `captures`, an empty array when the command made
none. A `run` that named an `output` (capability `run.output`) has
`"output": true` on the elements of that name, and a failed command's
result carries `failed_step` (see "Output capture and the failing step"
in `js_packages.md`).

A saved capture's step record carries a short preview in `observed`
(at most 512 bytes, cut at a character boundary) with
`observed_truncated: true` when it was cut; text output prints it as
`… [captures/0001-page.html 5242880 bytes]`. The value itself is the
file, so a record stays small however large the page. An artifact entry
carries `kind`, `path`, `rel`, `sha256`, `bytes` and, where known,
`media_type`; a `download` artifact adds `url` and `suggested_name`
(null on the light class, which gets no download events). `webprobe
diff` compares saved captures by sha256 and prints
`capture sha256 A -> B` for a changed one, and `file sha256 A -> B` for a
screenshot, a download or a cookie jar whose bytes changed.

## `show=`

`show=` on a capturing step controls only how that capture's value
prints in `text` output: `value` (one line), `json`, `table` (a list of
records), `path` (a screenshot or download path) or `none`, the same as
no `show=`: the value on one line. To keep a
value out of the output, capture it with `secret=#true` or run at
`quiet`. It never decides whether an event is written, and
`ndjson` and `json` always carry the value.

## `cache_key`

A result may carry `cache_key`, `"sha256:<hex>"`, a digest of
everything that decides its outcome: the webprobe version, the document
bytes and the bytes of every imported fragment, the wire schema, the
browser's class, engine, version and variant, the `set` pairs, the host
files read and, in a session, a digest of the `init` fields that shape
results (capture storage, guards, certificate stance, level, purpose,
class and timeout). Two results with the
same key came from the same inputs. It is `null`, never absent, when
any of these holds:

- a `set` value is secret, or the document reads `env` or calls a
  `provider`;
- the browser is an override (`--browser-path`, `--light-binary`) or its
  version is unknown;
- `--map-host` or `--tls-host` is in force, or a persistent profile is
  reused;
- the document or the session serves a directory (`serve`);
- in a session: the command is an `op`, `vars` or anything but a `run`;
  the `run` is not the first command after `ready`; or the session
  serves directories.

It is `run.json` `cache_key`, `result.json` `verdict.summary.cache_key`,
and the `cache_key` of a session `run` result; the session summary's
is `null`. A key is never derived from a secret.

## `browser`

`run.json` `browser.engine` and `browser.version`, and
`verdict.summary.browser` (`{engine, version}`), say which build ran,
so a run record is self-describing. `engine` is `chromium` (the full
class, including the headless shell), `firefox`, `webkit` or
`lightpanda`; `version` is the managed build's version. Each is `null`
where it is not known, as for a binary named by `--browser-path` or
`--light-binary`, never a guess. `summary.browser` itself is `null` for
a verb that resolved no browser (`vet`, or a run refused before
resolution). The session summary carries the same object.

## Meters

`run.json` `meters` and `verdict.summary.meters` hold what the run cost
the host. A value that was not measured is `null`, never `0`.

- `queued_ms`, `queue_bypassed`: the queue wait, and how many later
  requests were granted ahead.
- `browser_wall_ms`: the grant's wall time, from grant to release.
  `mem_mib_ms` is `reservation.mem_mib * browser_wall_ms`, exactly.
- `reservation`: `{mem_mib, millicores, origin, cpu_origin}`, each
  origin one of `default`, `learned`, `declared`.
- `cpu_usec`: the grant's cgroup CPU time; `peak`: `{mem_bytes,
  cpu_millicores_smoothed}`, high-water marks since the grant.
- `net`: `{requests, failed, bytes_in, bytes_out, by_origin}` counted
  from the browser's CDP network events (no bodies, no HAR; approximate, since cache and service-worker answers are included). `by_origin`
  lists the 16 largest origins by bytes in, then an `other` row;
  an origin that overlaps a secret reads `«redacted»`. `net` is `null`
  and `net_counted` is `"unavailable"` where the engine declares no
  network counter (the firefox and webkit engines); otherwise
  `net_counted` is `"cdp-network-events"`. Both classes count the same
  way: `bytes_in` is the bytes the wire carried for each finished
  request, headers included and compressed bodies at their encoded
  size, so a page reads the same `requests` and `bytes_in` on light as
  on full; `bytes_out` is built from each browser's own request
  headers, which differ.
- `http_step`: `{requests, bytes_in, bytes_out}` of the `http` steps,
  counted in webprobe's own client; zeros when there are none.

A lease timeout or refusal reports an object with `queued_ms` set and
the browser fields `null`. `vet` has `meters: null`. Meters never
change the verdict or the exit.

In a session, `ready.meters` covers grant to ready and each command's
`result.meters` covers the time since the previous scope ended (idle
time is charged to the command), with `command_wall_ms` the time from
accepted to result, and `queued_ms` and `queue_bypassed` 0. The session
summary's `meters` is the whole; `ready.browser_wall_ms` plus every
result's plus the tail after the last result equals it, and `cpu_usec`,
`net` and `http_step` partition the same way. `peak` stays grant-wide.

## Secrets

Secret values are captures marked `secret=#true`, secret params and
`let` bindings, `env` reads, provider results marked secret, and every
value derived from one. All output passes through one funnel that
redacts secrets before encoding, so redaction holds in every encoding,
at every level, and in every text artifact. It knows a value as it is
written, in base64 of its own, and with any of its characters escaped
as an address, a sent form, HTML, JSON or a quoted string escapes
them, whichever ones the page or its server chose to escape. It also
knows a value of several lines in the one line a text read makes of it,
and one that can stand in a host name in small letters. What changes a
value in another way (reverses, hashes or cuts it, writes it in other
letters, with its accents apart from their letters, in hexadecimal, as `head-hex` does, or in the escapes of CSS,
encodes it twice or together with other text, as `Basic` credentials
are) shows what no redaction can know. Redacted values print as
`«secret:<name>»`; comparisons on secrets run on the real values and
print redacted operands. There is no flag that reveals them. A secret
shorter than 4 bytes is refused rather than redacted (see
`document_anatomy.md`), since scrubbing it would shred every line.

The browser's own output (`logs/browser.log`, see `cli_invocation.md`)
passes the same redaction before it lands: a secret the browser itself
printed (a url it logged, a page error naming a query) reads
`«redacted»` there, and a log in which a form survives is never
written.

A number is redacted when its whole literal is a secret's value: a
meter, count, size or duration that equals a bound `pin=7368491` reads
as the string `"«secret:pin»"` where the number stood, on stdout and in
every record of the run tree (`run.json`, `result.json`,
`events.ndjson`, `captures.ndjson`). A number that only contains the
digits is left alone. A reader of those fields accepts a string where
it expects a number.

After a run that bound a secret, every text artifact is scanned again
for the secret's literal and encoded forms. A hit fails the run with
exit 1, and the artifact is withheld. Screenshots and downloads cannot
be scanned that way, and the summary says so whenever a secret was
bound.

A value written before it was bound as a secret has leaked, since a
`webprobe session` cannot recall a line it already sent. The session
redacts every line it writes against the secrets bound at that moment
(object keys, strings and numbers equal to a secret; `provider_call`
alone goes to the host provider in clear), and keeps those bytes as a
transcript in the run tree at `session/wire.ndjson` (additive; read back against the
final vault at the end). When a command binds a secret that equals text
an earlier wire line carried, the transcript is rewritten without it,
the command fails (exit 1 for the session) and its `result` carries
`leaked_earlier: <n>`, the number of wire lines that carried a form of
it. Steps the init level keeps off the wire never count; a `result`
is on the wire at every level, so an inline capture it lists does. A
file withheld for the same reason loses its preview and inline value
too. Each command's document, kept in the run tree as
`session/NNNN-<id>.kdl` (the path its `accepted` names), is written
redacted against the secrets bound at that moment and rewritten
redacted when a later command binds a secret it holds, so no file of
the tree keeps the value. A document that cannot be redacted is removed
instead, and the command (or, at the end, the session) ends as
infrastructure with `redaction-failed`, naming it as withheld.
