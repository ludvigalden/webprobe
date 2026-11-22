Pre-port note dated 2026-11-04; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 40 — Lease and queue

webprobe owns its lease ledger and queue (decisions 2, 4 and 11): it
reimplements the semantics of Vista's `vista-browser` and never calls
it. webprobe supersedes vista-browser — its queue is the sole
host-wide browser arbiter for both classes, and vista-browser is
retired. Every browser process, light or full, starts only under a
live webprobe grant. How many run at once is set by a resource budget
(decisions 12–13, ratified 2026-10-20), not by a fixed browser count.
The finer admission parameters were ratified at the 2026-10-21 design
gate (design: `an uncommitted work record`).
Evidence: `an uncommitted work record`.

## Resource-budget admission — ratified part

The user ruled on two things only: the budget's scope with a host
guard (round-1 choice "webprobe's own + host guard"), and its
enforcement (round-1 choice "Kernel cap + smoothed").

**Budget scope (decision 12).** Everything webprobe spawns — browsers,
helpers, servers — together stays within **20% of RAM and 40% of
CPU**. The percentages are of webprobe's attributed usage, not of the
whole machine: the literal reading would never admit anything (this
host runs at 44–50% RAM and 31–84% CPU before webprobe starts). One
host-wide ledger covers every webprobe invocation on the host,
regardless of user.

**Host-health guard (decision 12).** On top of the budget, a new
browser is admitted only while the machine has its reservation plus
1 GiB of memory available and memory pressure (PSI) is ≤ 5%. CPU
pressure is reported but does not block, initially (the earlier finding report a ratification question
recommendation; Story 1 confirms).

**Enforcement (decision 13).**

- Linux: one parent cgroup holds everything webprobe spawns, with the
  kernel capping it at 40% of cores (`cpu.max`, 100 ms period) and 20%
  of RAM (`memory.max`). Browsers are the reserved unit.
- Admission decisions use a smoothed 5–10 s average, not instantaneous
  samples, so chromium's CPU bursts do not flap admission.
- macOS has no cgroups: smoothed admission is the only control.

## Admission defaults — ratified 2026-10-21

Originally the earlier finding report research recommendations; ratified as listed.

- **Effective total (the earlier finding report a ratification question).** "Total" is the tighter of the host
  total and any enclosing cgroup limit (a container, a slice).
- **Over-reservation kill (the earlier finding report a ratification question).** A running browser above
  **1.5× its reservation** is killed alone, as an infrastructure exit
  for that run. Short of that, webprobe pauses admission and lets the
  kernel throttle; it never kills for pressure alone.
- **Reservations (the earlier finding report a ratification question, §4.1).** Each grant carries a memory and
  CPU reservation (the ratified host guard presupposes one). Per-class
  defaults (measured 2026-11-04 from leased runs: full 640 MiB / 1.25 cores, light 64 MiB / 0.3 core; the ratified strawman was full 768 MiB / 1 core, light 96 MiB / 0.25 core)
  can be raised by the document and are replaced by learned
  per-document peaks once runs exist. Admission counts, for each
  running browser, the larger of its reservation and its observed use.
- **Hysteresis (the earlier finding report §4.3).** Admit while the ledger is below 90% of
  budget; once admission has paused, resume only below 80%.
- **Queue fairness (the earlier finding report a ratification question).** FIFO, except that a request that fits
  now may jump ahead of the head, with a cap on how many times the
  head may be bypassed — so light requests do not wait behind a full
  request that needs 1.5 GiB, and the full request is not starved.
- **Coordination (the earlier finding report a ratification question).** Lock files plus a ledger, no daemon in
  v1: one lock serialises each ledger change, one liveness lock per
  grant proves its holder is alive, and each grant's entry carries its
  reservation. This is vista-browser's scheme extended with
  reservations.

Details decided and ratified: ledger `$WEBPROBE_LEDGER` →
`/run/webprobe` → `/tmp/webprobe` (darwin `/tmp/webprobe`), network
filesystems refused; cgroup `webprobe.slice` under the nearest
`+cpu +memory`-delegated ancestor with one `<grant-id>.scope` per grant
(delegation failure = infra refusal); learned peaks keyed by
`sha256(input.kdl) + class` after ≥ 3 samples; bypass cap 3 per head;
smoothing 8 s EWMA; CPU PSI report-only; cross-user: per-user
enforcement + host-wide admission, an admin-created
`/run/webprobe.slice` as optional hardening. Still open: reservation
calibration (re-measured in the driver story).

## Semantics to reimplement (from `vista-browser`, Go v0.5.0-dev)

Source: `Vista/tools/vista-browser` (`main.go`, `schema.go`,
`admission.go`, `hold.go`, `shim.go`), surveyed in the discovery report
`an uncommitted work record` §5.

- **Verbs:** request, hold, extend, release, status, probe, doctor.
  Every verb writes a JSON answer to stdout before any non-zero exit.
- **Request inputs:** agent id, work item, purpose (shown to waiters),
  kind (closed set), max duration, wait timeout, server ports, a
  liveness descriptor. (Vista refused `max-top-level-browsers` other
  than 1; webprobe replaces that count with a reservation per grant.)
- **Queue:** FIFO tickets with liveness-probed waiters;
  `queuePosition` and `aheadOf[]` (named waiters) make "queued behind
  agent X evaluating Y" observable.
- **Grant:** ULID grant id, deadline, lock path, artifact root, two
  derived ports, an identity token, exported environment.
- **Liveness:** the requester holds a descriptor for its lifetime; a
  closed descriptor revokes. Note that `request -command` records a
  command but nothing executes it (a design finding), so the requester is the
  keeper. webprobe's own process holds liveness for its whole run —
  this removes the consumers' `sleep 900` keeper and mkfifo recipes.
- **Release on every exit path:** exit code, peak top-level browser
  count, artifact path; including SIGINT (drop guard plus signal
  handler).
- **Enforcement (Vista's, for reference):** Vista enforced through a
  shim at the Playwright registry's chromium basenames; lightpanda was
  never a shim target. webprobe enforces through its parent cgroup and
  by launching only its own managed install or an explicit override
  that does not resolve into the shared registry cache (decision 17),
  so the shim is irrelevant to it.

## Progress output (ratified)

While queued, report `queued #<position> behind <agent> (<purpose>)`
on each change: stderr in text mode, `queue` events in ndjson. The
quiet level suppresses it.

## Sessions (decision 16)

`webprobe session` holds one grant for its whole lifetime and executes
NDJSON commands from stdin; the grant is released when the pipe or the
calling JS process exits. The session's `init` command declares its
class (default full) and an optional raise-only `reserve`.

## Settled

- **an open question, closed (decision 11).** webprobe supersedes vista-browser; no
  coexistence mechanism with Vista's ledger, grants, or shim is
  designed.
- **an open question, closed (decision 17).** Full-class chromium is webprobe's
  managed, checksum-pinned install.
- **an open question, closed (decisions 12–13).** Resource-budget admission, above;
  decision 14 and the decision-13 tail ratified 2026-10-21.
