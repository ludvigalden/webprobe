# Fail-closed expectations

Write tests that cannot pass by accident, and read results the same
way. The exit table, its precedence and the vacuity rules are defined
in the usage profile's `exit_codes.md`; this page is how a test author
and a verifying agent apply them.

## Writing

- **Every document carries a check.** A document with no
  `expect`-family step anywhere is refused at vet (exit 2). Reads,
  screenshots, guards and `print` never make a run pass.
- **Put checks where they will run.** If every check sits in an
  untaken `if` branch or a loop that ran zero times, the run is vacuous
  (exit 5), not green. Before looping over a captured list, assert
  its size: `expect "${items.count}" gt 0`.
- **A missing element is an error, not an empty value.** A read whose
  locator matches nothing is exit 3. Do not write checks that "pass"
  on an empty string; mark a genuinely optional element
  `optional=#true` and accept the counted elision.
- **Layout checks need full.** Never route a geometry or style read
  through `eval` to dodge the class rule: under `class light` the
  layout tripwire refuses the step (`tripwire-layout-read`) the moment
  the script reads a layout API, and the light engine's layout numbers
  are placeholders anyway.
- **Forbid what a suite must not contain.** `forbid eval`,
  `forbid duration-waits`, `forbid optional` make those constructs vet
  refusals for that document.

## Reading a result

| Exit     | Report it as                                                          |
| -------- | --------------------------------------------------------------------- |
| 0        | verified — and quote the checks-executed count and the elision line   |
| 1        | refuted — quote each FAIL line                                        |
| 2        | not run — the document was refused; quote the vet diagnostics         |
| 3        | not verified — a step errored, so part of the document went unchecked |
| 4        | not run — infrastructure (no lease, no browser, provider unreachable) |
| 5        | not verified — vacuous: no check executed                             |
| 6        | not run — the command line was wrong                                  |
| 130, 143 | not run — interrupted                                                 |

- **Only exit 0 is a pass,** and only when the summary shows at least
  one check executed. An error outranks a FAIL, so a run with both
  exits 3: every FAIL is still listed and worth reading.
- **Read the elision line before trusting a pass.** Duration waits,
  `optional` misses, skipped matrix cells and `eval` uses are coverage
  gaps the run declared; a pass with elisions is a pass with stated
  limits.
- **No class downgrade, ever.** If the full class is unavailable the
  run exits 4; it never quietly runs on light. Check the class and its
  source in the verdict.
- **Durations are evidence.** Each step records how long it took; a
  run that "passed" in no time probably did nothing. A `serve
command=`'s health wait is the same evidence: the run's serve record
  carries the first-healthy duration, and a server under test that
  dies — before it is ready or mid-run — ends the run at exit 4
  (`serve-exited`, `serve-crashed`) instead of passing against a dead
  origin. A health path that never turns healthy is `serve-unhealthy`,
  exit 4.
- **External-tool audits never degrade.** An `axe` or `lighthouse`
  step resolves its pinned package through the global pnpm or npx at
  run time — nothing is bundled; the runner gets a cleared environment
  that keeps only how the host reaches the registry (`HTTP(S)_PROXY`,
  `NO_PROXY`, `ALL_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, any `npm_config_*`) and the package caches — and a
  missing toolchain
  (`node-toolchain-unavailable`), a tool that fails
  (`node-package-failed`) or a run past its deadline
  (`external-tool-timeout`) ends the run at exit 4 by name — and a
  session the same way, the failing command infra and session-fatal —
  never an empty audit, never a skipped score. An audit past its row
  cap refuses (`axe-truncated`, exit 3) rather than answer a prefix.
- **Record the literal exit code of the unpiped command.** In
  `webprobe run < doc.kdl | tee out.txt`, `$?` is `tee`'s status, not
  webprobe's. Run it unpiped, or read the pipeline's per-command
  status.
- **The run directory is the record.** `result.json` and
  `events.ndjson` keep the full trace whatever the output level, so a
  `--level quiet` run is still auditable afterwards.
