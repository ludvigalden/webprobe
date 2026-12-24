# Exit codes

| Code     | Name        | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0        | pass        | at least one check executed (under `purpose extract`: at least one required capture executed, whatever checks ran), every executed check passed (warnings allowed), nothing below applies                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 1        | fail        | at least one check FAILed, or a secret was found in an artifact or in earlier output of a session (`leaked_earlier`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 2        | invalid     | the document was refused before any lease: schema errors, plan refusals, a class or capability conflict, a name used but never bound, nested loops above 10,000 worst-case iterations (`loop-ceiling-exceeded`), a host read or delivered file (`upload`, `body-file`, `init-script file=`) that cannot be read before the lease (`host-file-missing`, `host-read-unmatched`, `host-path-unresolved`), no check anywhere in the document (`static-vacuous`), a saved capture that cannot be saved (`capture-save-without-as`, `capture-save-secret`), a `capture-storage` `min-bytes` outside 0..1048576 (`capture-storage-min-bytes`), an `html` read whose options exclude one another (`html-form`), a malformed or empty `identity` (`identity-invalid`), a `proxy` that is no `http` or `https` host and port (under `class light`, no `http` one, or a `bypass=` entry the light engine cannot match), sits in a session segment or beside a `lighthouse` step (`proxy-invalid`) or carries a literal credential (`proxy-credentials-literal`), an `identity` whose user agent names Mozilla under `class light` (`identity-impersonation-under-light`), an `identity` or `proxy` under a non-chromium engine (`engine-lacks-capability`), or under `purpose extract` no required capture site (`extract-no-capture`), a `secret` whose reference names no source or names one in a form it does not take (`secret-reference`), or a `secret` naming a command source no manifest entry declares (`secret-source-undeclared`), or a `fetch` whose `max-bytes` is above the ceiling a document may raise it to (`fetch-max-bytes-range`), a `secret` step whose `timeout-ms` is zero (`secret-timeout-zero`) |
| 3        | error       | a step could not be performed or evaluated: navigation failed, `allow-hosts` refused the navigation or a redirect of it (`host-refused`), a locator matched nothing or too much, a `check` or `fill` its element did not take (`action-no-effect`), an operand its check cannot compare (`operand-invalid`), a page that closed itself or went to another under the step (`page-gone`), a timeout, a bounded loop's `until` never held inside its bound (`bound-exhausted`), a layout read inside a light-class `eval` (the tripwire), use of a variable left unset, a provider returned an error, a secret bound at run time held fewer than 4 bytes (`secret-too-short`), a secret reference its source did not answer with one clean line — it exited with a status other than zero, printed nothing, or exited before its answer was whole (`secret-unresolved`), or its answer was more than one line, held a control character or leading or trailing whitespace (`secret-malformed`) — a `list`, `count` or `html all=#true` that produced fewer than its `min=` (`capture-below-min`), a `list` whose `append-to=` accumulation would pass its `append-limit=` under the default `fail` overflow (`append-overflow`), an inline capture over 1 MiB or inline captures over 8 MiB together (`capture-too-large-inline`, never absorbed by `optional`), an `html source=#true` whose document body the browser no longer holds, or on the light class a document it did not decode as UTF-8 (`source-unavailable`); under `webprobe session`, the init-declared wall-clock budget ran out (`session-timeout`), or a command ran past its own `deadline_ms` (`command-timeout`, that command's result only), a `fetch` answer that is not a 200, whose origin could not be reached or did not answer within its bound (`http-failed`), a body past its `max-bytes` ceiling (`fetch-too-large`), or one that ended before it was whole (`fetch-incomplete`)                           |
| 4        | infra       | an infrastructure failure: no lease, the document's whole-run deadline (`timeout run-ms`, armed at the lease grant so the queue wait never consumes it) expired (`run-timeout`), the requested class is unavailable, a browser install is missing or unverifiable, the browser crashed or was stopped for exceeding its reservation, a serve's port was taken, its health never turned healthy, or its process died, the node toolchain an `axe` or `lighthouse` step needs is missing or its pinned package failed, artifacts could not be written, a provider was unreachable or timed out, or a secret source's program is missing or could not start (`secret-unreachable`) or outlived its bound (`secret-timeout`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 5        | vacuous     | the document has checks, but none of them executed (under `purpose extract`: no required capture executed, whatever checks ran)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 6        | usage       | the command line was wrong, including a `--set` or `--set-env` secret of fewer than 4 bytes, an unset `--set-env` variable and a `param` bound by both flags; no document was judged                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 130, 143 | interrupted | SIGINT or SIGTERM (143 for SIGHUP too); the lease was still released                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

`webprobe vet` exits only 0, 2, 4 or 6, or 130/143 when interrupted.
`--help` and `--version` exit 0.

An interrupt removes what the run staged, including the copy of the
input placed in the document root, and the run directory records the
interrupted exit beside any condition observed before the signal. A
refusal or usage error decided before the signal keeps its code.

A `run` that ends without judging the document, interrupted, out of
`run-ms` or stopped by a failure of the browser, still reports the steps
it finished: they are on stdout before the verdict and in the run
directory. An interrupted run gives a caller that does not read stdout
half a second, and one that reads slowly three, then exits; the run
directory has it all either way.

## Retryable

Every verdict carries `"retryable": bool`, right after `reason` (in
ndjson, `result.json`, the `agent` summary, `run.json` and each session
`result`). It says whether running the same document again, unchanged,
on the same host may give a different exit: the cause is the host, the
transport or the queue, not the document or the page. It is computed
from the winning cause only: the code's own flag when the cause names
one, else the exit's default.

| Exit              | Default |
| ----------------- | ------- |
| 0, 1, 2, 3, 5, 6  | false   |
| 4 infra, 130, 143 | true    |

Overrides: `navigation-failed` and `http-failed` (exit 3) are true for a
transport failure and for the HTTP statuses 408, 429 and 5xx, and false for
any other status (404, 403, ...); a navigation the document's own
`route … abort` blocked is false, and so is `host-refused` (exit 3), a
navigation `allow-hosts` refused; `source-unavailable` is true when the
browser's transport failed and false when no response was observed.
A navigation the address itself settles is false too: one answered with
a file or with nothing on the full class (`net::ERR_ABORTED`), and redirects without end.
`fetch-incomplete` (exit 3) is true: the next connection may bring
the whole body, and so is a `download-failed` whose transfer broke off or
that a server answered with 408, 429 or 5xx. Where the browser tells no
status, as for a download a link's `download` attribute starts, it is
false. `session-timeout` (exit 130
on the command it cut, exit 3 on the session) is false; `fetch-too-large` (exit 3) is false. These infra codes are false, since the cause persists until someone
changes the host or the document: `node-toolchain-unavailable`,
`lightpanda-missing`, `browser-install-missing`,
`browser-install-unverifiable`, `browser-checksum-mismatch`,
`browser-path-shared-cache`, `browser-path-missing`,
`binary-lacks-extensions`, `binary-lacks-client-cert`,
`binary-lacks-persistent-profile`, `profile-version-newer`,
`nss-tools-missing`, `policy-write-refused`, `request-will-not-fit`,
`cgroup-delegation-missing`, `ledger-unusable`, `launch-without-grant`,
`driver-unavailable`, `serve-exited`, `pin-exists`, `input-too-large`
and `redaction-failed`. Every other infra code (`lease-timeout`,
`run-timeout`, `backend-crashed`, `over-reservation-kill`, the serve
port and readiness codes, `provider-unreachable`, ...) is true.

## Precedence

When several conditions hold in one run, the first that applies wins:

```text
6 usage > 2 invalid > 130/143 interrupted > 4 infra > 3 error > 1 fail > 5 vacuous > 0 pass
```

An error outranks a FAIL: when a step errors, the rest of its page and
every page after it are not run, so the run did not finish checking.
Only the other cells of a `matrix` still run, and what follows it; put
cases that are not to stop each other in cells or in documents of their
own. Every FAIL is still listed
in the output; only the exit code reports the error. Read the summary's
precedence line to see which condition decided the code.

## A missing target is an error

A read whose locator matches nothing (`text`, `attr`, `html`, `value`,
`style`, `box` and the like) is an execution error (3). It is never an
empty capture and never a FAIL. `optional=#true` turns the miss into a
counted `warn` and leaves the variable unset; the run continues with
the next step, which reads the page as it actually is, and using an
unset variable later is an error too. `count` and `list` treat zero
matches as a value, unless the read carries `min=<n>` (neither takes
`optional=#true`): a result below
`n` is the step error `capture-below-min` (exit 3), so an empty
list is never a quiet success where the
document says it must not be. `min=0` asks nothing. Put `min=` on the `list` or `count` of a scrape
whose page can silently change shape. An `optional` step whose secret capture holds
fewer than 4 bytes is absorbed the same way: a counted `warn` carrying
`secret-too-short`, with the name left unset. The same holds for a
failed navigation, a wait that timed out, and the own misses of
`http`, `response`, `download` and named `cookies` reads, and for a
short secret on `let`, `set` and `storage`; their transport and setup
failures still error, and so does an `eval` that throws. The full list
is under "Optional steps" in `document_anatomy.md`.

## Vacuity

Every document needs at least one check (`expect`, `expect-fields`,
`expect-focused`, `expect-ordered`, `expect-same-set` or
`expect-all-matches`). The `until`
of a `repeat` or `retry-until` loop also counts: it records a check
when it holds and is an error when its bound exhausts. Reads,
captures, actions, waits, screenshots and `print` are not checks.

- A document with no check anywhere, counting both branches of every
  `if` and every included fragment, is refused at vet (exit 2). A
  scrape therefore carries at least one check, such as
  `expect "${count}" gt 0`.
- A run whose checks all sat in untaken branches or empty loops exits 5.

### Documents that only capture

A document whose product is what it captures, not what it asserts,
declares it in its header, with the reason:

```kdl
probe "listing" {
    class light
    purpose extract reason="loam fetch op: structured capture, no assertion"
    page {
        goto "https://shop.example/list"
        list "css=.item" as=items min=1 {
            field name text
            field href attr "href"
        }
        html "css=main" as=main
    }
}
```

`purpose check` is the default and may be written. Under `purpose
extract` the rule is the same one, counted over captures:

- `purpose extract` names its `reason="…"`; without one the document
  is refused at vet as `extract-without-reason` (exit 2). `check`
  needs none.
- The document must hold at least one required capture site after
  include expansion, counting both branches of every `if`: a content
  read with `as=` (`text`, `html`, `value`, `natural`, `attr`, `list`,
  `count`, `title`, `url`), a `download`, a `screenshot as=`, or an
  `http save-body=#true`. An `optional=#true` step never counts, and
  neither do the environmental reads (`console`, `stability`,
  `cookies`, `storage`), `goto as=`, `eval`, `response` and the audit
  verbs. A document with none is refused at vet as
  `extract-no-capture` (exit 2). Checks may stand beside the captures.
- A run exits 0 only when at least one required capture executed and
  no step errored. Checks beside the captures still run and can FAIL,
  but they never stand in for a capture: a run whose captures all sat
  in untaken branches or empty loops exits 5 whatever checks ran. A
  read that matches nothing is still exit 3, and an `http
  save-body=#true` counts only when its answer is 2xx, since a saved
  error page is not a capture.
- `captures_executed` counts executions, so a capture inside a loop
  counts once per iteration.
- `purpose` is the document's, never a flag. Written twice it is
  `header-repeated`, and any value but `check` or `extract` is a schema
  error. `forbid` is unrelated and stays in force.
- Without `purpose extract`, captures never count: an undeclared
  capture-only scrape is still refused (`static-vacuous`).

The summary carries `purpose` and `counts.captures_executed`; `run.json`
carries `purpose` (null until the plan accepts the document) and
`captures_executed` at its top level. A `webprobe session` takes the
same declaration at `init` (`"purpose": "extract"`, a string; any other
value is a protocol violation, exit 6): its whole-session vacuity then
counts the required captures its commands executed instead of checks,
so a session that ran only checks is vacuous. A segment never declares a
purpose; the header belongs to `init`.

## Elisions

Four kinds of coverage gap are declared on the step that caused them
and counted in the summary:

- duration waits (`wait-at-least`);
- `optional` misses;
- skipped matrix cells (for example after `--bail`);
- `eval` and `init-script` uses.

An elision never changes the exit code by itself. The header item
`forbid eval|duration-waits|optional` turns the matching construct into
a vet refusal for documents that must have none. There is no
`--warn-as-fail` flag.

No degraded path exits 0. A missing backend is code 4, never a silent
class change, and a run that checked nothing is never a pass.
