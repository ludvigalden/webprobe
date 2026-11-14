# Exit codes

| Code     | Name        | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------- | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0        | pass        | at least one check executed, every executed check passed (warnings allowed), nothing below applies                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| 1        | fail        | at least one check FAILed, or a secret was found in an artifact                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 2        | invalid     | the document was refused before any lease: schema errors, plan refusals, a class or capability conflict, a name used but never bound, nested loops above 10,000 worst-case iterations (`loop-ceiling-exceeded`), a host read or delivered file (`upload`, `body-file`, `init-script file=`) that cannot be read before the lease (`host-file-missing`, `host-read-unmatched`, `host-path-unresolved`), no check anywhere in the document                                                                                                                                                                                                                                                                                                                                           |
| 3        | error       | a step could not be performed or evaluated: navigation failed, a locator matched nothing or too much, a timeout, a bounded loop's `until` never held inside its bound (`bound-exhausted`), a layout read inside a light-class `eval` (the tripwire), use of a variable left unset, a provider returned an error, a secret bound at run time held fewer than 4 bytes (`secret-too-short`); under `webprobe session`, the init-declared wall-clock budget ran out (`session-timeout`)                                                                                                          |
| 4        | infra       | an infrastructure failure: no lease, the document's whole-run deadline (`timeout run-ms`, armed at the lease grant so the queue wait never consumes it) expired (`run-timeout`), the requested class is unavailable, a browser install is missing or unverifiable, the browser crashed or was stopped for exceeding its reservation, a serve's port was taken, its health never turned healthy, or its process died, the node toolchain an `axe` or `lighthouse` step needs is missing or its pinned package failed, artifacts could not be written, a provider was unreachable or timed out |
| 5        | vacuous     | the document has checks, but none of them executed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| 6        | usage       | the command line was wrong, including a `--set` secret of fewer than 4 bytes; no document was judged                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 130, 143 | interrupted | SIGINT or SIGTERM; the lease was still released                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

`webprobe vet` exits only 0, 2, 4 or 6, or 130/143 when interrupted.
`--help` and `--version` exit 0.

An interrupt removes what the run staged, including the copy of the
input placed in the document root, and the run directory records the
interrupted exit beside any condition observed before the signal. A
refusal or usage error decided before the signal keeps its code.

## Precedence

When several conditions hold in one run, the first that applies wins:

```text
6 usage > 2 invalid > 130/143 interrupted > 4 infra > 3 error > 1 fail > 5 vacuous > 0 pass
```

An error outranks a FAIL: when a step errors, the rest of its page is
not run, so the run did not finish checking. Every FAIL is still listed
in the output; only the exit code reports the error. Read the summary's
precedence line to see which condition decided the code.

## A missing target is an error

A read whose locator matches nothing (`text`, `attr`, `html`, `value`,
`style`, `box` and the like) is an execution error (3). It is never an
empty capture and never a FAIL. `optional=#true` turns the miss into a
counted `warn` and leaves the variable unset; the run continues with
the next step, which reads the page as it actually is, and using an
unset variable later is an error too. `count` and `list` treat zero
matches as a value. An `optional` step whose secret capture holds
fewer than 4 bytes is absorbed the same way: a counted `warn` carrying
`secret-too-short`, with the name left unset. The same holds for the
own misses of `http`, `response`, `download` and named `cookies`
reads, and for a short secret on `let`, `set` and `storage`; their
transport and setup failures still error.

## Vacuity

Every document needs at least one check (`expect`, `expect-fields`,
`expect-focused`, `expect-ordered` or `expect-same-set`). The `until`
of a `repeat` or `retry-until` loop also counts: it records a check
when it holds and is an error when its bound exhausts. Reads,
captures, actions, waits, screenshots and `print` are not checks.

- A document with no check anywhere, counting both branches of every
  `if` and every included fragment, is refused at vet (exit 2). A
  scrape therefore carries at least one check, such as
  `expect "${count}" gt 0`.
- A run whose checks all sat in untaken branches or empty loops exits 5.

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
