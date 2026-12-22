# Queueing and leases

webprobe never starts a browser without a live lease, for either class.
Leases are granted from one host-wide queue that webprobe alone
arbitrates: every concurrent webprobe invocation on the machine, from
every user, shares it. How many browsers run at once is set by a
resource budget, not by a fixed count.

## The budget

- Everything webprobe spawns on the host — browsers, helper processes,
  static servers, provider processes — together stays within **20% of
  RAM and 40% of CPU**. "The host" means the tighter of the machine and
  any enclosing container limit.
- A single-tenant host, such as a CI runner whose job is the browser
  work, may raise or lower those shares: `WEBPROBE_BUDGET_CPU_PERCENT`
  and `WEBPROBE_BUDGET_MEMORY_PERCENT` each take a whole number of
  percent from 1 to 100 and replace the 40% and 20%. A full browser
  reserves 1.25 cores, so a 2-core runner needs at least 63% of its CPU
  (`WEBPROBE_BUDGET_CPU_PERCENT=80` leaves room for learned peaks). A
  set value that is anything else refuses `budget-override-invalid`
  (exit 4); it never falls back to the default. The shares are read by
  each invocation, so every webprobe sharing a host's queue should run
  with the same values. `webprobe status` prints the shares in effect,
  and `capabilities` the budget they give.
- A new browser is also admitted only while the machine has its
  reservation plus 1 GiB of memory available and memory pressure is
  low. A machine that is short of memory delays the run instead of
  being pushed further.
- On Linux the kernel enforces the budget for everything webprobe
  spawns. On macOS the budget is enforced at admission only.
- Linux enforcement uses cgroup v2, or on a host that mounts cgroup v1
  its `memory`, `cpu` and `cpuacct` hierarchies; a host with neither is
  refused. Under cgroup v1 every run declares the
  `cgroup-v1-enforcement` limitation (below).

## Reservations

Each lease reserves memory and CPU. The defaults are per class: full
640 MiB and 1.25 cores, light 64 MiB and 0.3 core. An engine selected
with `--engine firefox|webkit` is a full-class renderer and leases with
the full class's reservation; there is no engine-specific reservation.
A document can
raise its reservation with the `reserve memory-mib= cores=` header item,
but never lower it. A reservation larger than the whole budget is
refused at vet, so a document that can never fit is not queued forever.
After a few completed runs of the same document, webprobe uses the
peaks it observed instead of the class default.

A browser that grows past its reservation is throttled first. One that
exceeds 1.5 times its memory reservation is stopped, alone, and its run
ends with an infrastructure exit (4). webprobe never stops another run
to make room.

Under cgroup v1 the same hard limit and CPU quota hold, with two
differences the `cgroup-v1-enforcement` limitation stands for: nothing
throttles a browser between its reservation and the limit, and when
the kernel kills inside a grant it takes one process, the rest of the
grant being stopped by webprobe within a holder round.

## Queue order

The queue is first come, first served. A request that fits now may go
ahead of a larger one that does not, but at most three times in a row
for the same waiting request, so a large request is never starved.
Every bypass is reported to the request that was passed.

## What the caller sees

While queued, webprobe reports its position and who is ahead whenever
either changes:

```text
queued #2 behind agent-7 (checkout journey: sign in)
backfilled past you by agent-9
granted 01JD…
```

In `text` mode these lines go to stderr; in `ndjson` they are `queue`
events in the stream. `quiet` hides them. The summary records how long
the run waited.

## Release

The webprobe process holds its lease for its own lifetime. The lease is
released on every exit path: success, any failure, Ctrl-C, SIGTERM and SIGHUP.
If the process is killed outright, the operating system drops its hold
and the next waiter is admitted. There is no separate lease command,
keeper process or liveness pipe to manage. A `webprobe session` holds
one lease for the session's whole life (see `js_packages.md`).

## Failures

A lease request that can never fit, or that waits past its timeout, is
an infrastructure failure (exit 4), never a run without a browser.
Missing kernel support for the budget, an unusable queue directory and
a failed browser launch are infrastructure failures too.

## Inspecting the queue

Two read-only verbs watch the queue without joining it. Neither takes
or releases a lease, and neither creates the ledger; both exit 0 on a
machine where no ledger exists yet.

`webprobe status` prints one view of the ledger `run` would use: every
grant with its id, class, reservation, age and holder label, whether
its holder is still alive; the queue depth; the budget snapshot
(host, effective and budget memory and CPU, memory pressure); and the
learn files, valid or ignored; of more than ten valid ones the text
output gives the count alone. In `--format json` the whole answer is
one document, printed before the process exits, so a non-zero exit
never hides what could be read: an entry that cannot be read is
omitted from its list, named as an error line, and the exit is 4.

`webprobe probe` answers one question per grant, three ways:

- `alive` — the holder's liveness lock is held and the grant's cgroup
  scope holds processes;
- `stale` — the holder lives, but nothing runs in its scope;
- `gone` — the holder's lock is free; the next lease round reclaims
  the grant.

A grant that cannot be probed — an unreadable record, lock or
`cgroup.procs` — is omitted from the answer and named in the exit (4);
an unreadable lock is never reported as `gone`. `--grant ID` probes
one grant; repeat it for several.

`webprobe doctor` adds a lease reconciliation section, all of it
report-only: managed-install browser processes running outside every
live grant or scope (nothing is stopped — they are named, with pid,
executable and cgroup; a run that was killed is named with the
processes it left, which the next run that asks for a lease ends, along
with that run's browser profile), every `webprobe.slice` instance under the
cgroup hierarchy, where more than one means kernel enforcement is
split per user while admission stays host-wide, and learn files a run
would ignore, with the reason. A finding never fails a check; an
input the section cannot read does.
