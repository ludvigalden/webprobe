---
description: >-
  How to invoke webprobe and read its results — CLI, document anatomy,
  browser classes, output and verbosity, exit codes, queueing and leases.
  Draft spec: the webprobe binary does not exist yet.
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

**Status: draft spec.** webprobe is designed but not built. Nothing in
this package describes a working binary: verbs, flags, node names, and
exit codes are the current draft and may change before the first
release. Do not report a webprobe run as evidence until the binary
exists and the run actually happened.

webprobe reads one KDL document on stdin, validates it, leases a
browser, executes the document's steps, prints a result per reporting
step, and exits with a code that states the verdict:

```sh
webprobe run < journey.kdl          # validate, lease, execute, report
webprobe vet < journey.kdl          # validate only; no browser, no lease
```

Read on demand:

- the verbs, flags, and stdin contract — `reference/cli_invocation.md`
- the document's root node, settings, pages, and steps — `reference/document_anatomy.md`
- light vs full, and why layout reads force full — `reference/browser_classes.md`
- encodings, verbosity levels, and secret redaction — `reference/output_and_verbosity.md`
- the exit strata and what makes a run vacuous — `reference/exit_codes.md`
- the queue, leases, liveness, and progress output — `reference/queueing_and_leases.md`
- driving webprobe from JavaScript and vitest — `reference/js_packages.md`

A minimal example document is in `examples/minimal.kdl`.
