---
description: >-
  How to invoke webprobe and read its results — the CLI and stdin contract,
  document anatomy, browser classes, queueing and leases, output and
  verbosity, exit codes, providers, the JavaScript packages, and how the
  binary is distributed. The CLI's built verbs run documents on both
  classes and serve provider steps over both transports; the JavaScript
  packages exist as private workspace packages and are not published.
binds_to_depth: main...
agents:
  document_vetter:
    description: >-
      Checks that a webprobe document is valid before it is run, by
      piping it to `webprobe vet` and reporting the diagnostics and the
      literal exit code; never requests a browser.
    agent_depth: objective
---

# webprobe usage

`webprobe vet` and `webprobe run` are built and execute documents
against a leased browser of either class; so are `browsers`, `prune`,
`runs pin`, `doctor`, `status` and `probe`, the `session` NDJSON wire,
and the provider transports — a `provider` step is served by a
consumer subprocess or by the session's callback channel. The
spellings they accept are fixed by the schema and proven by the tool's
own fixture suites. Not built yet, and draft where described: the
`explain` verb. `webprobe schema` prints and writes the schema, whose
version and compatibility promise `reference/cli_invocation.md` states. The JavaScript packages are built under
`pkg/es` and stay unpublished by decision.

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
- driving webprobe from JavaScript and vitest, and `webprobe session` — `reference/js_packages.md` (private packages; not published)
- the session wire's contract: its JSON Schema, the framing rules and the mapping for a session-program host — `reference/session_wire.md`
- release archives, channels, the Homebrew tap, and the shared queue directory's administrator recipe — `reference/distribution.md`

A minimal example document is in `examples/minimal.kdl`.
