# Queueing and leases (draft)

webprobe never starts a browser without a live lease, for both classes.
Leases are granted from a host-wide queue that webprobe alone
arbitrates. How many browsers run at once is set by a resource budget,
not a fixed count:

- everything webprobe spawns on the host — browsers, helpers, servers,
  across every concurrent webprobe invocation — stays within 20% of
  RAM and 40% of CPU (of the host, or of an enclosing container limit
  if that is tighter);
- each lease reserves memory and CPU by browser class (light is far
  cheaper than full), and a document may raise its reservation;
- a new browser also waits while the machine itself is short of free
  memory or under memory pressure;
- the queue is first come, first served, except that a request that
  fits now may go ahead of a large one that does not — a bounded
  number of times, so the large one is not starved.

On Linux the budget is enforced by the kernel; a browser that grows far
past its reservation is stopped and its run ends with an infrastructure
exit.

## What the caller sees

- While queued, webprobe reports its position and who is ahead, on
  each change:
  `queued #2 behind agent-7 (checkout journey: sign in)` — on stderr in
  `text` mode, as `queue` events in `ndjson`. `quiet` hides it.
- Once granted, the run proceeds; the summary line records how long the
  run waited.
- The lease is released on every exit path, including Ctrl-C, with the
  run's exit code.

## What the caller does not do

There is no separate lease command, keeper process, or liveness pipe to
manage: the webprobe process holds the lease for its own lifetime. If
the process dies, the lease lapses and the next waiter is admitted.

## Draft inputs

A run's lease request carries its name and first label as the purpose
shown to other waiters, the run timeout as its maximum duration, and a
wait timeout. A lease that cannot be obtained within the wait timeout
is an infrastructure failure (exit 4), never a run without a browser.
