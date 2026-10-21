# Queueing and leases (draft spec)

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
- A new browser is also admitted only while the machine has its
  reservation plus 1 GiB of memory available and memory pressure is
  low. A machine that is short of memory delays the run instead of
  being pushed further.
- On Linux the kernel enforces the budget for everything webprobe
  spawns. On macOS the budget is enforced at admission only.

## Reservations

Each lease reserves memory and CPU. The defaults are per class: full
768 MiB and 1 core, light 96 MiB and a quarter core. A document can
raise its reservation with the `reserve memory-mib= cores=` header item,
but never lower it. A reservation larger than the whole budget is
refused at vet, so a document that can never fit is not queued forever.
After a few completed runs of the same document, webprobe uses the
peaks it observed instead of the class default.

A browser that grows past its reservation is throttled first. One that
exceeds 1.5 times its memory reservation is stopped, alone, and its run
ends with an infrastructure exit (4). webprobe never stops another run
to make room.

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
released on every exit path: success, any failure, Ctrl-C and SIGTERM.
If the process is killed outright, the operating system drops its hold
and the next waiter is admitted. There is no separate lease command,
keeper process or liveness pipe to manage. A `webprobe session` holds
one lease for the session's whole life (see `js_packages.md`).

## Failures

A lease request that can never fit, or that waits past its timeout, is
an infrastructure failure (exit 4), never a run without a browser.
Missing kernel support for the budget, an unusable queue directory and
a failed browser launch are infrastructure failures too.
