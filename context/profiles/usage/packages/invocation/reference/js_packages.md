# JavaScript packages and sessions

Two TypeScript packages drive the same binary from JavaScript. They are
**not published to npm**: they are private workspace packages inside
the webprobe repository, at `pkg/es/core` and `pkg/es/vitest`, and the
npm names below are reserved for a future publishing plan.

| Package         | Reserved npm name              | Use                                                              |
| --------------- | ------------------------------ | ---------------------------------------------------------------- |
| `pkg/es/core`   | `@ludvigalden/webprobe-core`   | resolve the binary, one-shot runs, live sessions, typed outcomes |
| `pkg/es/vitest` | `@ludvigalden/webprobe-vitest` | turn documents and sessions into vitest tests                    |

## Installing the private packages

Until publishing is scheduled, consumers install the packages
directly from the webprobe repository, at an `es-v<version>` tag, each
by its path in the repository (the root is the Cargo workspace and has
no `package.json`):

```sh
pnpm add \
  "@ludvigalden/webprobe-core@github:ludvigalden/webprobe#es-v<version>&path:pkg/es/core" \
  "@ludvigalden/webprobe-vitest@github:ludvigalden/webprobe#es-v<version>&path:pkg/es/vitest"
```

`@ludvigalden/webprobe-vitest` takes `@ludvigalden/webprobe-core` and
`vitest` as peer dependencies: the consumer installs core beside it, at
the same tag (the peer range is that tag's exact version), and its own
vitest runs the suites. While iterating, a consumer may link a local
checkout instead (`pnpm link` / `link:` in dev). No consumer registry
is required and nothing is published.

The packages ship TypeScript source (their `exports` map points at
`src/*.ts`), so the consumer's test transform compiles them; there is
no build step.

Each `es` release accepts the binary of the `webprobe` release beside
it: `SUPPORTED_BINARY_RANGE` (`^0.10` today) is one minor line of the
binary, and the `webprobe.esrange` lint fails when it no longer covers
the version in `Cargo.toml`.

## Finding the binary

The binary is resolved from, in order: a configured path, then
`WEBPROBE_BINARY_PATH`, then a `PATH` probe. Each candidate must answer
`webprobe --version`. A configured path or environment value that fails
is an error; it never falls back to the next source. No binary at all
is a typed error, never a skipped test.

## One-shot runs

`run(kdl, options)` pipes the document to
`webprobe run --format json`, validates the single JSON result
strictly, and checks that the process exit code matches the summary.
Every call carries a timeout; on expiry the child is interrupted so
webprobe releases its lease, then killed. The outcome is a typed value:

| `kind`        | Code     |
| ------------- | -------- |
| `pass`        | 0        |
| `fail`        | 1        |
| `invalid`     | 2        |
| `error`       | 3        |
| `infra`       | 4        |
| `vacuous`     | 5        |
| `interrupted` | 130, 143 |

A usage error (6) is thrown as a programmer error instead, because no
document was judged. `mapHost` passes `--map-host` rules, hostname to
`ADDRESS[:PORT]`, and `tlsHost` passes `--tls-host` names (see
`cli_invocation.md`). Any other code is a contract error. A `kdl`
template tag quotes interpolated values safely; secrets go through
`set`, never into the document text. A secret has no `set` spelling in
a one-shot run, whose values would be on webprobe's command line, where
other local users can read them; a command-line caller binds a secret
`param` with `webprobe run --set-env NAME=VAR` (the value comes from the
environment variable `VAR`), and a session binds it through the `set`
envelope, which is on no command line.

## Sessions: `webprobe session`

A session holds one lease for its whole life and runs a sequence of
document segments against the same browser, cookies and variables. It
is the place for work that has to happen in JavaScript between segments:
reading files that need custom parsing, querying a database, running a
host program, polling an inbox.

The wire is NDJSON: commands on stdin, events on stdout, human
diagnostics on stderr. Its contract, the JSON Schema of every line in
and out (`contracts/webprobe-session-1.schema.json`), and the framing a
host builds against are in `session_wire.md`.

1. webprobe writes `hello` with the protocol it speaks
   (`"protocol": "webprobe-session/1"`), its versions, its capabilities
   and its limits (see "A long-lived host" below), before it reads
   stdin.
2. The client's first command is `init`: the protocol version, the class
   (default `full`), an optional reservation raise, the document root, a
   label, the provider names it will serve, the level, a session
   timeout (`timeout_ms`), an idle bound (`idle_timeout_ms`),
   `ignore_https_errors`, `guard`, `serve` and `purpose`
   (`"check"` by default, or `"extract"`). webprobe queues,
   then writes `ready` once the lease is held and the browser is up.
   No browser exists before `ready`.
3. The client sends `run` commands (a KDL segment, the body of an
   implicit `probe`) or `op` commands (one step as JSON, lowered to the
   same KDL node). It can also send `vars`, `reset`, `provide`,
   `cancel` and `close`.
4. For each command webprobe streams `step` events (the same step
   record as a one-shot run) and ends with one `result` carrying that
   command's own outcome and exit code. The `init` level filters those
   events as `--level` filters a run (see `output_and_verbosity.md`).
   At the default `steps`, a successful action such as a `click` or
   `fill` streams no event; a failed one always does. Set
   `level: "trace"` to stream every step, including what each action
   observed. The session's run directory records `trace` whatever the
   level.
   The lines, with the fields each needs:

   ```json
   {"v":1,"id":"i1","type":"init","version":1,"class":"full","root":"."}
   {"v":1,"id":"c1","type":"run","kdl":"goto \"http://localhost:8080/\"\ntext \"css=h1\" as=title"}
   {"v":1,"id":"c2","type":"op","op":"click","args":{"target":"css=#save"},"deadline_ms":10000}
   {"v":1,"id":"x1","type":"close"}
   ```

   `args` holds a node's fields by the names `webprobe schema` gives them.
   Steps with no `page` around them go on in the page the last such command
   left.
5. On `close`, or when stdin reaches end of file, webprobe finishes the
   running command, writes a `summary`, releases the lease and exits.
   Commands read after `close` are not answered. End of file without
   `close` exits 130 (`end-of-input`), whatever the commands did: send
   `close` first.

`ignore_https_errors: true` sets the certificate stance of the
session's default context, so a bare segment reaches a self-signed
origin; it defaults to `false`, and any other value is a protocol
violation. A segment's own `context` may carry `ignore-https-errors`
as a run's does. The stance belongs to the one browser process: it
freezes at `init`, or at the first context a session opens. A later
context asking for the other stance fails only that command with
`process-options-frozen` (exit 3), and the session carries on. A named
context re-entered with options it did not open with fails the same
way with `context-options-differ`. A segment's context may carry
`identity`, which is a context option; it may not carry `proxy`, which
belongs to the browser process the session launched at `init`
(`proxy-invalid`).

`guard` sets the background tripwires every segment runs under, the
way a run's header `guard` does for its whole walk (a segment holds no
`guard` of its own). It is an object whose keys are `console`,
`page_error`, `csp_violation` and `external`, each taking the header
property's modes (`fail`, `warn`, `off`; `external` takes `block`,
`record` or `allow`). Absent keys keep the header defaults, so a
session with no `guard` already fails a command on a console or page
error. A guard event fails the command that observed it (exit 1); a
`warn` guard records a warning; `external: "block"` fails the command
on a request to an origin the session has neither navigated to nor
holds as a segment's base (the page persists, so an origin an earlier
segment reached stays internal), and a watch webprobe cannot arm is an infrastructure
failure (exit 4), never a pass. What a page raises between two commands
fails the next one that runs on; where a `reset` or the session's end
closes the page first, it fails the session (`between commands: guard/…`
in the summary's reason), never the command that follows. An unknown key or mode is a protocol
violation (exit 6), and `csp_violation: "fail"` on the light class is
refused at init (exit 2), because light cannot observe CSP.

`serve` maps names to directories resolved under the session root;
each is served on a derived loopback port for the session's life, its
origin bound as a persisted session name (readable via `vars`), with
the same outside-root refusal as a run's `serve`, and the server stops
at session end. Its names, and those of `set`, are spelled as a
document's (`my-site`, never `mySite`); any other is refused.

A segment's captures (`as=`) and `let` names belong to that segment
alone; a later segment can bind the same names afresh. The way a value
reaches later commands is `set`: `set <name> <value>` at the segment's
top level, in its `page` or in a `context`, or a `set` entry on the
`run` command itself. A `set` name persists for the session's life,
and another `set` of it — from the wire or a later segment — replaces
the value; a `let` or capture of a persisted name is refused. A
segment refused at validation binds nothing: its `run` `set` values
roll back. A secret `set` value shorter than 4 bytes refuses its `run`
command as `invalid` before anything binds, and the session's exit
counts it as an error. `vars` (`Session.vars` in `@ludvigalden/webprobe-core`)
reads persisted names only; naming a capture is refused.

Each segment
is validated before it touches the browser, its host reads and delivered files included; a refused segment does not
end the session, but counts as an error in the session's exit code.
An infrastructure failure ends the session with exit 4. Otherwise the
session exits with the same precedence as a one-shot run, computed over
all its commands, and a session that executed no check at all exits 5, unless it was
opened with `purpose: "extract"`, which judges the session by the required
captures it executed instead (checks then never stand in for a capture).
A protocol violation exits 6.

The audit verbs run in sessions exactly as in one-shot runs: an `axe`
segment step resolves the pinned axe-core through the global node
toolchain under the session's grant, injects it into the session's own
page, and reports through the same `step` and `result` events any
other step uses — no audit-specific event exists. Like any capture its bound rows
end with the segment; `set` them to keep them for later commands. `lighthouse` runs the same
way, launching its second browser inside the session's grant, so a
session that runs it should reserve for two. Both are full-class only
(a light session refuses them at validation), and a missing toolchain
ends the session at exit 4 naming `node-toolchain-unavailable` —
never a degraded or empty audit.

The lease is released when the JavaScript process exits for any reason,
because the pipe closes; no JavaScript-side cleanup is required.

In `@ludvigalden/webprobe-core`, `openSession(options)` returns a
`Session` with `run`, `op`, `vars` and `close`; `providers` handlers in
the options answer provider calls over the session callback (see
`providers.md`); a handler's `signal` aborts when its call times out or
its command ends, and what it answers after that goes nowhere. Once the
session is over, a further `run` or `op` rejects at once with the reason.
The options carry `ignoreHttpsErrors` (boolean) and
`guard` (`console`, `pageError`, `cspViolation` each `fail`, `warn` or
`off`; `external` `block`, `record` or `allow`) with the same spellings
and defaults as the wire's `ignore_https_errors` and `guard`, sent only
when set.

### A long-lived host

A host that drives many unrelated fetches keeps one session per
concurrent fetch: N fetches at once are N `webprobe session`
processes, each with its own lease, which the queue admits against the
host budget like any other run. One session never runs two commands at
once, and webprobe has no pooling flag and no daemon. Between
unrelated fetches the host sends `reset`.

`hello`, written before stdin is read, carries what a host checks
before it sends `init`, and a host that does not speak the protocol
refuses there:

| Field | Value |
|---|---|
| `protocol` | `"webprobe-session/1"`: the wire's name and major version |
| `versions` | `[1]`, the `v` and `init.version` webprobe accepts |
| `webprobe` | the release version, such as `"0.2.0"` |
| `schema_version` | the schema's version N: a document accepted under N stays accepted under every release of N |
| `schema` | the schema's tree digest, `sha256:<hex>`: what `webprobe schema --digest` prints, and what the host records as the schema it vetted against |
| `capabilities` | what this build's wire offers: `kdl`, `ops`, `providers.callback`, `meters`, `captures.artifacts`, `reset`, `purpose.extract`, `net.counters`, `cancel.queued`, `deadline`, `idle_timeout`, `cookies.inline`, `run.output`, `run.headers`, `run.reset` |
| `max_line_bytes` | 16 777 216: one command line past it ends the session `input-too-large` (exit 4) |
| `max_document_bytes` | 1 048 576: a `run` segment past it is refused as `invalid` (`input-too-large`), as stdin past it is for `webprobe run` |
| `max_session_ms` | 86 400 000: the most `init.timeout_ms`, `init.idle_timeout_ms` or a `deadline_ms` may be |
| `default_session_ms` | 1 800 000: the session timeout when `init` sets none |
| `max_inline_capture_bytes` | 1 048 576 |

`net.counters` names the build's network counter; whether the launched
engine has it is `ready.browser.net_counters` (both chromium and
lightpanda declare it; for an engine that does not, every `meters.net`
is `null`).

`ready` reports what the session holds:

- `browser`: `class`, `engine` (`chromium` or `lightpanda`, or the
  managed engine), `version`, `variant` (`full`, `headless-shell` or
  `null`), `source` (`served`, `managed` or `override`), `verified`
  (whether that version is one the capability declarations were
  recorded against) and `net_counters`.
- `reservation`: `mem_mib`, `millicores`, and where each came from,
  `origin` and `cpu_origin` (`default`, `learned` or `declared`).
- `grant`, `timeout_ms` and `idle_timeout_ms` as in force, `run_dir`
  (the absolute path of the session's run directory, under the chosen
  runs root; `artifacts` is the same path, kept for older hosts) and
  `meters` for the launch.

A host that gives `--runs-dir` (or `WEBPROBE_RUNS_DIR`) its own scratch
area reads `run_dir` from `ready` to find the session's records, and
removes the run afterwards with `webprobe runs rm <id>` once the
session has ended. A session's `summary` carries `browser`,
`{engine, version}` (`null` for each where the build is unknown, as
for an override binary).

Every `result` is the one terminal line of its command and carries
`status`, `code` (the command's exit code), `exit_name` (the exit
table's name for it), `cancelled`, `retryable`, `leaked_earlier`,
`duration_ms`, `captures`, `meters` and `cache_key`; a timeout's names
its `cause` (`command-timeout`, `session-timeout`). An `init` refused
before `ready` (a reservation, a `serve` directory or a guard the
class cannot keep) is answered by a `result` too, with only `status`
(`invalid`), `code`, `reason` and `leaked_earlier`, and the session
exits 2 without `ready` or `summary`. `close` is the only command without a result: the
`summary` follows it. The `summary` names how the session ended in
`end`: `close`, `idle-timeout`, `end-of-input`, `session-timeout`,
`protocol-error`, `input-too-large`, `broken-pipe` or `infra`. The
`summary` also carries `browser`, `{engine, version}` of the build the
session ran, each `null` where unknown (see `output_and_verbosity.md`).

`reset` (`{"v":1,"id":"r1","type":"reset"}`) closes every page and
context the session holds, so the cookie jar, storage, routes, extra
headers and init scripts go with them, and drops every session
variable except the init `serve` origins. The browser, the lease, the
providers, the guards and the secret registry (values once bound stay
redacted) stay, as does what belongs to the run tree: the wire
transcript and the capture file numbering. Popups the old pages opened
and the document responses a `source=#true` read kept go with the
pages, so the session after a reset behaves as a fresh one. Its result
is a pass with `captures: []` and the meters of its own scope, and the next command starts from clean state again,
so a `run` after it carries a `cache_key`. `"keep_jar": true` is
refused as `invalid`: cookies cross a fetch boundary only on purpose,
with `set-cookie` or `load_cookies_json`. The browser process keeps the
certificate stance it froze at its first context. A reset the browser
fails is infrastructure and ends the session (exit 4), since its state
can no longer be trusted. That a closed context takes its cookie jar
with it is the browser's own behaviour, which the drive suite's reset
rows pin on both classes; it is verified on the full class, and on the
light class not yet against a real Lightpanda.

`cancel` (`{"v":1,"id":"k1","type":"cancel","target":"c7"}`) names a
command the session has read:

- the running command stops at its next step boundary, inside the
  driver wait it is in, or within 200 ms inside a provider callback
  it is waiting on; its result is `interrupted` (code 130) with
  `cancelled: true` and `retryable: true`;
- a command still queued behind another never runs; its result is the
  same, with `duration_ms` 0;
- a command already finished is past cancelling.

The cancel then gets its own result, a `pass` naming the `target` and
whether it `applied`. A cancel naming an id the session never read is
a protocol violation (exit 6). A cancelled command weighs nothing in
the session's exit: the steps it finished, a FAIL included, are told on
the wire and in the run directory, and the `summary` does not count them. `cancelled` is `true` only on a result that is
still `interrupted`: a cancelled command whose result the transcript
turned into a failure says `false`.

### Output capture and the failing step

`"output": "<name>"` on a `run` (capability `run.output`) names the
capture the host takes as that command's output: the `as=` name of a
read, `screenshot` or `download` the segment makes. Every element of the
result's `captures` with that name then carries `"output": true`, in
manifest order, so a capture inside a loop marks every iteration; the
other elements carry no `output` key. A segment that made no capture of
that name (it failed first, or an `optional` read missed) marks none: the
name is not checked against the segment, and an empty `output` or one
that is not a string is a protocol violation (exit 6). `op` takes no
`output`.

A `result` whose `status` is `fail` or `error` carries `failed_step`
when a step did it: the first step of the command that failed or
errored, as `{"index", "path", "node", "line", "label", "status",
"code"}`. `index` counts the command's step records from 0 in execution
order, `path` is the address its `step` event carries (`cmd:<id>/…`),
`node` the node it ran, `line` its 1-based line in the segment sent
(as the `step` event's `line` is; `null` for a step with no line), `label` its `label=`, `status` its
step status (`FAIL` or `error`) and `code` the code naming the cause
(`null` when it names none). A command that ended on a deadline, a
cancel or infrastructure carries none: read its `precedence_reason`.

### Headers and clean state on one command

`"headers": {"X-Trace": "a1", "Authorization": {"value": "…", "secret":
true}}` on a `run` (capability `run.headers`) gives every page the
command uses these request headers, in every context it opens or
re-enters, whatever the segment's shape, and takes them off again when
the command ends. They go where `extra-headers` go: with the page's own
requests, its subresources and any other origin it calls or is
redirected to included, so guard a token with `allow-hosts`. Requests
made inside a worker or inside a frame from another site do not carry
them, nor do `http` steps, which name their own. Of a name both give, in
any case, the segment's own `extra-headers` win, and an earlier
command's do not. Values bind as `set` values do: a `secret` one is
redacted everywhere and needs at least 4 bytes. Refused as `invalid`: a
name or value HTTP does not allow, a value that is not ASCII or has a
space or tab at either end (the site would receive another text), and
`Host`, `Content-Length`, `Connection` and `Transfer-Encoding`, which are
the browser's to set. Two spellings of one name are a protocol
violation. `op` takes no `headers`.

`"reset": true` on a `run` (capability `run.reset`) starts the command
from clean state, as a `reset` sent before it would, in one round trip:
its work is in the command's own result, `deadline_ms` and meters, the
command's `set` binds after it, and its result carries a `cache_key`. A
segment refused as `invalid` never ran, so it resets nothing. A reset the
browser fails ends the session, as the `reset` command's does.

### What a session fixes and what a command may choose

One session is one browser, so these are chosen once, at `init`, and no
command changes them: `class`, `purpose` (the session's own exit is judged
by it), `capture_storage`, `guard`, `ignore_https_errors`, `serve`,
`reserve`, `level`, `root`, `label`, `timeout_ms`, `idle_timeout_ms` and the claimed `providers`. That is by
design, not a gap: a host that runs unrelated work through shared
sessions keys them by the `init` fields it sends, `class`, `purpose` and
`capture_storage` first, and never by the document. Everything else is a
command's: its segment, `set`, `output`, `headers`, `reset` and
`deadline_ms`. `allow-hosts` lies between: the first command that runs
after `ready` or a reset fixes it until the next reset.

`deadline_ms` on `run` and `op` bounds that command from the moment it
starts: when webprobe takes it off the queue, so time spent queued
behind another command does not count, and vetting does. Past it the
command stops at its next step boundary, inside its driver wait or
within 200 ms inside a provider callback, and fails `error` (code 3)
with `cause: "command-timeout"`, which is retryable and weighs in the
session's exit as an error, like any other timeout. A step no boundary
can cut short (a navigation, a call into a manifest provider, which
its own timeout bounds) may finish after the deadline; the command
then still fails `command-timeout`, never `pass`. After a cancel or a deadline the session is
usable: the page is left as the stopped step left it, so send `reset`
before an unrelated fetch.

`init.idle_timeout_ms` bounds the wait between commands (from `ready`
or the last `result`): when no command arrives in time, the session
ends itself as `close` would, judged over its commands, and its
summary says `"end": "idle-timeout"`; the lease is released.
`timeout_ms` still bounds the whole session (`session-timeout`). Each
of the three bounds is a whole number from 1 to `max_session_ms`;
anything else is a protocol violation, never a default.

Closing stdin is a release path, not an error in the commands: the
summary says `"end": "end-of-input"`, the lease is released and the
session exits 130 (interrupted), as a signal would end it. A host that
wants the exit judged over its commands sends `close` first.

What changed for a host written against the earlier wire:

- `init.timeout_ms` out of range or not a whole number is a protocol
  violation (exit 6); before, it fell back to the default silently.
  `idle_timeout_ms` and `deadline_ms` follow the same rule.
- `cancel` may name any command the session read, running, queued or
  finished, and gets its own `result` line; before, it applied only to
  the running command and had no result. A cancel naming an id the
  session never read is a protocol violation.
- New fields: `hello.schema_version` (and `hello.schema`, now the canonical `sha256:<hex>` tree digest where it was a bare hex one), `hello.protocol`, `max_line_bytes`, `max_document_bytes`,
  `max_session_ms` and `default_session_ms`; `ready.browser`,
  `ready.reservation`, `ready.timeout_ms` and `ready.idle_timeout_ms`;
  `exit_name`, `cancelled` and `cause` on results; `summary.end`; new
  capabilities. A host that ignores unknown fields reads every old
  line as before.
- New commands and fields: `reset`, `deadline_ms`,
  `init.idle_timeout_ms` and `op load_cookies_json`; the
  `command-timeout` code.
- A `run` segment over `max_document_bytes` is refused as `invalid`.
- `run.output` (capability `run.output`) and `failed_step` on a result:
  see "Output capture and the failing step".
- `run.headers` and `run.reset` (capabilities of the same names): see
  "Headers and clean state on one command".

`{"v":1,"id":"j1","type":"op","op":"load_cookies_json","args":{"jar":{…}}}`
loads a `webprobe-cookie-jar/1` object (the format `cookies save=`
writes and `load-cookies` reads) into the current context's jar, so a
persona's cookies never touch disk. Every non-empty value is bound as
a secret before anything runs and is redacted from every event and
record; the segment the run directory keeps is
`load-cookies "(inline jar)"`, no file is recorded in `host_files`,
and the command line itself is never written anywhere. A value shorter
than 4 bytes cannot be redacted safely and refuses the command, as does
a jar of another format.

The values are bound like any other secret, so the wire's redaction
and its `leaked_earlier` count cover them (see the session transcript
in output_and_verbosity.md): a value an earlier line already carried
fails the command.

### Meters, retryable and cache keys on the wire

- `ready` carries `meters` for the launch scope (grant to ready).
- Every `result` carries `retryable`, `meters` and `cache_key`.
  `result.meters` covers the time since the previous scope ended, idle
  time included; its `queued_ms` and `queue_bypassed` are 0 and its
  `command_wall_ms` is the time from `accepted` to `result`. The
  scopes sum to the summary's `meters`, which holds the whole session
  (see `output_and_verbosity.md`).
- Requests are metered as their own typed counts, beside bytes and time:
  `meters.net.requests` and `failed` for the browser's (`by_origin`
  splits them), `meters.http_step.requests` for the `http` steps'. A
  budget on requests charges the sum of the two, and knows that it is a
  floor: requests made inside a worker or a frame from another site are
  not counted, and where `meters.net_counted` is `unavailable`,
  `meters.net` is `null`, which is unknown and not 0. webprobe meters no
  money: no price reaches it. What it can spend on an account is a paid
  challenge solve, and only where a solver key is given.
- `cache_key` is a string only on a `run` command from clean state
  (the first command after `ready` or after a successful `reset`, or
  one that carries `"reset": true`), with
  no secret `set` or header, no `env` or `provider` step, no override browser and
  no served directory; it is `null` on every other result and in the
  summary.

## vitest

- `probeTest(name, kdl, options)` registers one test for one document.
  Every FAIL becomes an assertion failure naming the step, the observed
  and the expected value. An error, refusal, infrastructure failure or
  interrupt fails the test as an error, so a host fault never reads as
  "your page is wrong". A vacuous run fails the test.
- `sessionSuite(name, options, body)` opens one session for the suite,
  and `step(name, fn)` maps each segment to a test. A step that executed
  no check fails unless it is declared as setup.
- Elisions ride each command's result and every failure message that
  a step with elisions produces.

These suites run a real binary against real pages: they are work tests,
not mocked unit tests.

## Publishing plan (not scheduled)

Publish under `@ludvigalden/webprobe-*`, with per-platform binary
packages such as `@ludvigalden/webprobe-linux-arm64`. The plain
`@ludvigalden/webprobe` name is reserved for later use.
