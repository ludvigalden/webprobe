# Output modes and verbosity (draft)

Two independent settings: the **encoding** decides how results are
written, and the **verbosity** decides which events are written.

## Encodings

- **`text`** (default): one line per reporting step.
  ```
  ok   primary button colour :: rgb(31, 95, 153)
  FAIL button height >= 44px :: 40 (expected ge 44) [width=320]
  warn optional banner absent
  · title = "Welcome"
  12 ok, 1 FAIL, 1 warn in 12.4s (browser full, queued 38s)
  ```
  Matrix runs suffix each line with the cell, for example
  `[width=320 scheme=dark]`. Failure lines name the step's locator and
  index.
- **`ndjson`**: one JSON event per step, plus lifecycle events
  (`queue`, `grant`, `release`). Draft fields: `t`, `run`, `page`,
  `matrix`, `step`, `idx`, `kind`, `label`, `status`, `observed`,
  `expected`, `duration_ms`, `artifact`.
- **`json`**: one document at the end of the run with every check,
  capture, artifact, and the lease record. Use it when an agent wants a
  single parse.

## Verbosity

| Level | Writes |
|---|---|
| `quiet` | the final summary and every FAIL |
| `steps` (default) | one line per reporting step, plus queue status |
| `trace` | every step, including waits with durations, locator match counts, network events |
| `debug` | browser protocol traffic and the page console |

## What a step shows

`show=value|json|table|none` on a read step controls how its capture is
printed. The final set of `show=` values is still being defined.

## Secrets

Captures marked `secret=#true` and environment reads are redacted in
every encoding and at every verbosity. An OTP read through a consumer
provider is never printed.
