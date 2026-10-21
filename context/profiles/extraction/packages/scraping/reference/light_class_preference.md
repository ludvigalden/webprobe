# Light-class preference (draft)

Extraction rarely needs layout, so default to `browser light`: it is
cheaper and queues faster. Light handles navigation, DOM reads,
counting, lists, response and cookie inspection, and console capture.

Escalate to `full` when the document needs:

- screenshots or pixels;
- computed style, element boxes, or overflow;
- a script step whose result might depend on layout.

webprobe refuses a `light` document that uses a full-only step, and a
script step needs `full` or an explicit class. It never silently
switches class; if light is unavailable on the host, the run fails with
an infrastructure exit (4).

A document that both extracts and takes screenshots needs `full` for
the whole run in the current draft; per-page classes are proposed, not
decided.
