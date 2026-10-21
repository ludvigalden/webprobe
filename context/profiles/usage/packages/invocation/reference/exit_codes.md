# Exit codes (draft)

| Code | Meaning |
|---|---|
| 0 | every check passed (warnings allowed), and at least one check or capture actually executed |
| 1 | at least one check FAILed |
| 2 | the document is invalid or the plan was refused; no browser was requested |
| 3 | execution error: navigation failed, an action's target was not found, a timeout |
| 4 | infrastructure: no lease, browser launch failed, the requested class is unavailable, a provider is unreachable |
| 5 | vacuous: nothing executed (for example, every branch was skipped) |

Rules that hold regardless of the final table:

- No degraded path exits 0. A missing backend is code 4, never a
  silent class downgrade.
- A run that executed nothing is not a pass.
- Every elision is listed in the final summary: duration waits,
  `optional` misses, skipped matrix cells, and script-step uses.

Still being defined: the precedence when one run produces both a FAIL
and an execution error, and whether a read whose target is absent is a
FAIL or an execution error. Until the tool settles them, treat any
non-zero exit as "not verified" and read the summary.
