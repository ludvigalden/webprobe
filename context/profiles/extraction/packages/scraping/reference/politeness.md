# Politeness (draft)

Extraction runs against sites you do not own, so keep load and scope
deliberate:

- Bound every loop with `limit=` and keep it as small as the task
  needs.
- Respect the site's terms and robots policy; extract only what the
  task requires.
- Do not hammer: every browser is leased and queued under webprobe's
  host-wide resource budget, so concurrent runs are already bounded.
  Within a run, prefer one list read over many per-element page loads.
- Avoid fixed delays as a throttle; when a delay is genuinely needed,
  use `wait-at-least <ms> reason="…"` so it is capped (1000 ms by
  default) and listed as an elision.
- Block or record third-party requests with `guard external=block` or
  `external=record` when they are not part of the content.
- Never print credentials or tokens; mark such captures
  `secret=#true`.
