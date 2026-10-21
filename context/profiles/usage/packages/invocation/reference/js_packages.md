# JS packages (draft)

For callers that prefer JavaScript, two packages drive the same
binary. They are **not published yet**: today they are private
workspace packages inside the webprobe repository, and the npm names
below are reserved for the future publishing plan.

| Package | Reserved npm name | Use |
|---|---|---|
| `pkg/es/core` | `@ludvigalden/webprobe-core` | resolve and run the binary; one-shot runs; live sessions |
| `pkg/es/vitest` | `@ludvigalden/webprobe-vitest` | turn a document's checks into vitest assertions and failures |

## How they work

- The binary is found by a configured path, then `WEBPROBE_BINARY_PATH`,
  then a PATH probe; each candidate is verified with
  `webprobe --version`. No binary is a typed error, not a fallback.
- One-shot calls pipe the KDL document to `webprobe run --output json`,
  validate the result strictly, surface the exit code as a typed value,
  and always apply a timeout.
- A **session** opens `webprobe session`, sends NDJSON commands on
  stdin — KDL fragments or typed operations — and streams results back.
  One browser lease stays open for the session's lifetime and is
  released when the JS process or the pipe ends. This is the intended
  home for expected values computed in JS (reading host files,
  querying a database, polling an inbox) between document segments.

The future plan (not scheduled): publish under `@ludvigalden/webprobe-*`
with per-platform binary packages (`@ludvigalden/webprobe-linux-arm64`
and siblings); the plain `@ludvigalden/webprobe` name is reserved for
later use.
