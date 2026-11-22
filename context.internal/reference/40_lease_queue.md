# Lease and queue

The consumer module's `queueing_and_leases.md` describes what a caller
sees: the budget, reservations, queue order, release, and the
inspection verbs. This page records the admission model behind it, as
`pkg/rs/lease/` implements it, and why it is shaped that way.

## Why a budget and not a browser count

webprobe is the only browser arbiter on the host, for both classes,
and every concurrent invocation from every user shares one ledger. A
fixed browser count either starves light runs behind full ones or
overcommits the host, so admission is by resources instead.

The budget is webprobe's own attributed share — everything it spawns,
browsers, helpers, servers and providers together — capped at 20% of
RAM and 40% of CPU (`BUDGET_MEMORY_PERCENT`, `BUDGET_CPU_PERCENT` in
`probe.rs`). It is not a share of the whole machine's load: a busy
development host idles well above those levels before webprobe starts,
and a whole-host reading would never admit anything. "Total" is the
tighter of the host total and any enclosing cgroup limit.

## Admission

One fenced round reaps dead grants, probes the host once, reads the
CPU history, and then a pure decision answers admit, wait or refuse
(`admit.rs`).

- **Host-health guard.** A browser is admitted only while available
  memory covers its reservation plus 1 GiB (`GUARD_HEADROOM_BYTES`)
  and memory pressure (PSI) is at most 5% (`PSI_LIMIT_HUNDREDTHS`).
  CPU pressure is reported, not blocking.
- **Counting.** Each running grant counts as the larger of its
  reservation and its observed use.
- **Hysteresis.** Admit while the ledger is below 90% of the budget
  (`ADMIT_PERCENT`); after a pause, resume only at or below 80%
  (`RESUME_PERCENT`), so admission does not flap at the boundary.
- **Smoothing.** CPU use is an 8 s EWMA of the parent cgroup's usage
  (`usage.rs`), so a browser's launch burst does not pause admission;
  a grant also gets a 3 s settle window (`SETTLE_MS`) before the next
  admission.

## Reservations and learned peaks

Class defaults (`reserve.rs`) are full 640 MiB / 1250 millicores and
light 64 MiB / 300 millicores, measured from leased runs of light and
heavy documents with headroom over the worst observed peaks (full
455 MiB / 1221 mc, light 47.3 MiB / 273 mc). A document's `reserve`
header raises them field by field and never lowers them. After three
completed runs (`LEARN_MIN_RUNS`), learned peaks keyed by the input's
sha256 and the class (`learn.rs`, an α 0.5 EWMA rounded up so an
estimate never understates) replace the default. Recalibrate the class
defaults from leased runs when the pinned browsers move.

## Queue fairness

FIFO with bounded backfill (`queue.rs`): a request that fits now may
go ahead of a head that does not, at most three times in a row for
the same head (`BYPASS_CAP`), so light requests do not wait behind a
large full request and the large request is never starved. Every
bypass is reported to the request that was passed.

## Enforcement on Linux

`cgroup.rs` walks to the nearest ancestor with `+cpu +memory`
delegated, creates `webprobe.slice` there capped at the budget
(`cpu.max` over a 100 ms period, `memory.max`), and puts each grant in
its own `<grant-id>.scope` with `memory.high` at 1.25× and
`memory.max` at 1.5× its reservation. Between the two the kernel
throttles and admission pauses; at 1.5× the browser is killed alone
and its run ends with an infrastructure exit. Nothing is ever killed
for pressure alone. A failed delegation is an infrastructure refusal
that names the remedy. Across users, enforcement is per user while
admission stays host-wide; an administrator-created delegated
`webprobe.slice` unit (the recipe is in the consumer module's
`distribution.md`) is optional hardening that makes enforcement
host-wide too.

### On a cgroup v1 host

A host that mounts cgroup v1 (a root without `cgroup.controllers` that
holds the `memory`, `cpu` and `cpuacct` trees) gets the same slice and
scopes from `cgroup/legacy.rs`, kept once per hierarchy and nested
under the process's own cgroup in each, so every enclosing limit stays
in force. The `memory` copy is the one a grant records
(`/memory/…/webprobe.slice/<id>.scope`); the copies in the other
hierarchies follow it by name, which is how a dead holder's scope is
reclaimed from the record alone.

| cgroup v2                          | cgroup v1                                                        |
| ---------------------------------- | ---------------------------------------------------------------- |
| `memory.max`                       | `memory.limit_in_bytes`                                          |
| `memory.high`                      | `memory.soft_limit_in_bytes`, which steers reclaim and throttles nothing |
| `memory.swap.max 0`                | `memory.memsw.limit_in_bytes` at the limit, else `memory.swappiness 0` |
| `memory.oom.group`                 | none: the holder's round ends the scope after a kernel kill      |
| `memory.events`                    | `memory.failcnt`, and `oom_kill` of `memory.oom_control`         |
| `memory.peak`                      | `memory.max_usage_in_bytes`                                      |
| `cpu.max`                          | `cpu.cfs_quota_us` over `cpu.cfs_period_us`                      |
| `cpu.stat` `usage_usec`            | `cpuacct.usage`, in nanoseconds                                  |
| `cgroup.kill`                      | SIGKILL to each process, repeated until the scope is empty       |

A child is written to the scope's `cgroup.procs` in every hierarchy
before it executes, and a launcher witnesses all of them
(`Scope::cgroup_of`). What v1 cannot do is declared, not hidden: every
run on such a host carries the `cgroup-v1-enforcement` limitation. A
host with neither layout is still refused.

## Coordination

Lock files and a ledger, no daemon: the `fence` lock serializes every
ledger change, and one liveness lock per grant proves its holder
alive. The ledger root is `$WEBPROBE_LEDGER`, then `/run/webprobe`,
then `/tmp/webprobe` (on darwin always `/tmp/webprobe`); a network filesystem
never hosts it (`location.rs`). The webprobe process holds its grant's
liveness for its whole life and releases on every exit path, signals
included, so there is no keeper process and no separate lease command.
