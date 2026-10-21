---
description: >-
  How to invoke webprobe and read its results — the CLI and stdin contract,
  document anatomy, browser classes, queueing and leases, output and
  verbosity, exit codes, providers, and the JavaScript packages. Draft
  spec: the webprobe binary does not exist yet.
binds_to_depth: main...
agents:
  document_vetter:
    description: >-
      PENDING — the webprobe binary does not exist yet. Checks that a
      webprobe document is valid before it is run, by piping it to
      `webprobe vet` and reporting the diagnostics and the literal exit
      code; never requests a browser.
    agent_depth: objective
---

# webprobe usage (draft spec)

**Status: draft spec.** webprobe is designed but not built. The design
is settled, but nothing in this package describes a working binary:
verb, flag, node and field spellings may still change during
implementation. Do not report a webprobe run as evidence until the
binary exists and the run actually happened.

webprobe reads one KDL document on stdin, validates it, queues for and
leases a browser, executes the document's steps, prints a result per
reporting step, and exits with a code that states the verdict:

```sh
webprobe vet < journey.kdl          # validate only; no lease, no browser
webprobe run < journey.kdl          # validate, lease, execute, report
```

Read on demand:

- the verbs, flags, stdin contract and run artifacts — `reference/cli_invocation.md`
- the `probe` root, header items, contexts, pages, steps, locators and variables — `reference/document_anatomy.md`
- light vs full, the class rule, and why layout reads need full — `reference/browser_classes.md`
- the host-wide queue, resource-budget admission, leases and progress output — `reference/queueing_and_leases.md`
- encodings, verbosity levels, the per-step record and redaction — `reference/output_and_verbosity.md`
- the exit codes, their precedence, vacuity and elisions — `reference/exit_codes.md`
- consumer-supplied providers (OTP codes, inbox reads, database queries) — `reference/providers.md`
- driving webprobe from JavaScript and vitest, and `webprobe session` — `reference/js_packages.md`

A minimal example document is in `examples/minimal.kdl`.
