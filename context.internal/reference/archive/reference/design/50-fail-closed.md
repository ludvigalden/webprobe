Pre-port note dated 2026-11-13; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 50 — Fail-closed semantics

Design constraint, derived rather than user-ratified (intent decision 6, relabelled after intent validation a validation finding), and binding for design: no degraded path exits 0.

- A missing or broken backend is an infrastructure failure, never a
  silent downgrade from full to light.
- A run that executed zero checks is vacuous and exits non-zero.
- Every elision is declared in the verdict: duration waits,
  `optional` misses, skipped matrix cells, `eval` uses.
- Each step records its duration; a zero-duration pass is suspect.
- `vet` refusals happen before any lease is requested.

## Exit codes (ratified 2026-10-21)

| Code | Meaning |
|---|---|
| 0 | ≥ 1 check executed, all `ok`/`warn`, no error, no infra, no leak hit |
| 1 | ≥ 1 FAIL, or a secret leak-scan hit |
| 2 | invalid: refused before any lease (kdlith diagnostics, plan refusals, static vacuity, every host read — values reads and the files `upload`/`body-file`/`init-script file=` deliver — missing or unreadable, a ruling) |
| 3 | execution error (navigation, locator zero/ambiguous, timeout, loop-bound exhaustion, absent-target read, provider op error) |
| 4 | infrastructure (lease/admission, the whole-run deadline, install, backend missing, persistence, provider unreachable or timed out, 1.5× kill) |
| 5 | vacuous: check sites exist but none executed |
| 6 | usage (CLI misuse before stdin is read) |
| 130 / 143 | interrupted (SIGINT / SIGTERM), after release |

Cause codes behind the rows (2026-11-10 wave, decision a workaround): every
timeout names its subject — `step-timeout` (3), `session-timeout` (3,
the session's init-declared wall-clock budget), `lease-timeout` (4),
`provider-timeout` (4), `external-tool-timeout` (4), `run-timeout`
(4, the one-shot run's `timeout run-ms` whole-run deadline — ruled
2026-11-10 consistent with `--lease-timeout` semantics: infra class,
a named code, and the outer cap over per-step timeouts, so a smaller
per-step timeout fires first while run-ms catches what steps let
slip; armed at the lease grant since the 2026-11-11 re-decision —
resolution and the queue wait are excluded, so a queued run's bounded
wait ends `lease-timeout`, never `run-timeout`). Loop-bound
exhaustion — a `repeat … until` or `retry-until` whose `until` never
holds inside its bound — is an execution error (3) named
`bound-exhausted`, never a FAIL: an exhausted loop judged nothing, so
a FAIL would overstate coverage.

Precedence (total): `6 > 2 > 130/143 > 4 > 3 > 1 > 5 > 0`. Error
outranks fail: a run with one FAIL and one error exits 3, because part
of the document went unchecked.

- **Absent-target read** (a design finding closed): an execution error (3), never a
  null capture.
- **Vacuity:** every document needs at least one check. Captures,
  actions, waits, prints and screenshots are not checks; a
  capture-only scrape is refused at vet (2).
- **Elisions:** exactly the four classes above, declared per step and
  counted; they never change the code by themselves. `forbid …` in
  the header turns them into vet refusals. An `optional` miss scopes
  to its own step: since the 2026-11-11 ruling the walk continues
  with the next step against actual page state (the earlier
  miss-aborts-the-remainder behavior is retired); only a step *error*
  not-runs the rest of its page.

## Precedent to avoid

FQ's `fq-shots.mjs` swallows screenshot errors and DOM-removal errors
and exits 0, and launches chromium ungranted (a design finding). webprobe must not
reproduce either.
