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
directly from the webprobe repository. The package-manager posture
measured across the consumer corpus: the pnpm-workspace consumers
(`packageManager` pnpm, private workspaces) add them as a git
dependency (`pnpm add @ludvigalden/webprobe-core
github:ludvigalden/webprobe#<tag>`) or link a local checkout
(`pnpm link` / `link:` in dev) while iterating; the npm-based
consumer uses the same git dependency spelling (`npm install
github:ludvigalden/webprobe#<tag>`) or `npm link`. No consumer
registry is required and nothing is published.

`@ludvigalden/webprobe-vitest` carries `vitest` as a peer dependency:
the consumer's own vitest install runs the suites. The packages ship
TypeScript source (their `exports` map points at `src/*.ts`), so the
consumer's test transform compiles them; there is no build step.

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
`set`, never into the document text.

## Sessions: `webprobe session`

A session holds one lease for its whole life and runs a sequence of
document segments against the same browser, cookies and variables. It
is the place for work that has to happen in JavaScript between segments:
reading files that need custom parsing, querying a database, running a
host program, polling an inbox.

The wire is NDJSON: commands on stdin, events on stdout, human
diagnostics on stderr.

1. webprobe writes `hello` with its protocol versions and capabilities.
2. The client's first command is `init`: the protocol version, the class
   (default `full`), an optional reservation raise, the document root, a
   label, the provider names it will serve, the level, a session
   timeout, `ignore_https_errors`, `guard`, `serve` and `purpose`
   (`"check"` by default, or `"extract"`). webprobe queues,
   then writes `ready` once the lease is held. No browser exists before
   `ready`.
3. The client sends `run` commands (a KDL segment, the body of an
   implicit `probe`) or `op` commands (one step as JSON, lowered to the
   same KDL node). It can also send `vars`, `provide`, `cancel` and
   `close`.
4. For each command webprobe streams `step` events (the same step
   record as a one-shot run) and ends with one `result` carrying that
   command's own outcome and exit code. The `init` level filters those
   events as `--level` filters a run (see `output_and_verbosity.md`).
   At the default `steps`, a successful action such as a `click` or
   `fill` streams no event; a failed one always does. Set
   `level: "trace"` to stream every step, including what each action
   observed. The session's run directory records `trace` whatever the
   level.
5. On `close`, or when stdin reaches end of file, webprobe finishes or
   cancels the running command, writes a `summary`, releases the lease
   and exits.

`ignore_https_errors: true` sets the certificate stance of the
session's default context, so a bare segment reaches a self-signed
origin; it defaults to `false`, and any other value is a protocol
violation. A segment's own `context` may carry `ignore-https-errors`
as a run's does. The stance belongs to the one browser process: it
freezes at `init`, or at the first context a session opens. A later
context asking for the other stance fails only that command with
`process-options-frozen` (exit 3), and the session carries on. A named
context re-entered with options it did not open with fails the same
way with `context-options-differ`.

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
failure (exit 4), never a pass. An unknown key or mode is a protocol
violation (exit 6), and `csp_violation: "fail"` on the light class is
refused at init (exit 2), because light cannot observe CSP.

`serve` maps names to directories resolved under the session root;
each is served on a derived loopback port for the session's life, its
origin bound as a persisted session name (readable via `vars`), with
the same outside-root refusal as a run's `serve`, and the server stops
at session end.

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
`providers.md`). The options carry `ignoreHttpsErrors` (boolean) and
`guard` (`console`, `pageError`, `cspViolation` each `fail`, `warn` or
`off`; `external` `block`, `record` or `allow`) with the same spellings
and defaults as the wire's `ignore_https_errors` and `guard`, sent only
when set.

### Meters, retryable and cache keys on the wire

- `ready` carries `meters` for the launch scope (grant to ready).
- Every `result` carries `retryable`, `meters` and `cache_key`.
  `result.meters` covers the time since the previous scope ended, idle
  time included; its `queued_ms` and `queue_bypassed` are 0 and its
  `command_wall_ms` is the time from `accepted` to `result`. The
  scopes sum to the summary's `meters`, which holds the whole session
  (see `output_and_verbosity.md`).
- `cache_key` is a string only on a `run` command that is the first
  command after `ready`, with no secret `set`, no `env` or `provider`
  step, no override browser and no served directory; it is `null` on
  every other result and absent from the summary.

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
