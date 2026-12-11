# Politeness

Extraction often runs against sites you do not own, so keep load and
scope deliberate.

- Bound every loop with `limit=` and keep it as small as the task
  needs. Use `overflow=elide` when you deliberately want only the first
  items; the skipped remainder is declared in the output.
- Respect the site's terms and robots policy, and extract only what the
  task requires. webprobe has no robots layer: it never reads
  `robots.txt`, so honouring it is the author's (or the host's) choice,
  made before the document is written. It does solve challenges by
  default when a CapSolver key is in the environment
  (`cli_invocation.md`); solving a site's challenge costs money and
  bypasses a block the site put up, so make that choice as deliberately
  as ignoring its robots policy, and say so in the document's `reason`.
- Prefer one `list` read over a page load per item when the list page
  already holds the fields you need.
- Concurrency is bounded for you: every browser, light or full, is
  leased and queued under webprobe's host-wide resource budget.
- Do not throttle with fixed delays. When a pause is genuinely needed,
  use `wait-at-least <ms> reason="…"`. It is capped at 1000 ms unless
  the header's `wait-cap` raises it (to at most 5000 ms) and is counted
  as an elision. `forbid duration-waits` refuses it outright.
- Keep third-party traffic out of the run when it is not part of the
  content: the header's `guard external=block` fails the run the
  moment a request leaves the origins the run holds internal (every
  `serve` origin, the `base`, and each URL the run navigates to), and
  `external=record` runs with that gap declared. A guard is not a
  check, so the document still needs its own.
- Never put credentials or tokens in a document. Bind them with
  `--set`, `env` or a provider, and mark any capture that holds one
  `secret=#true` so it is redacted from every output and artifact.
