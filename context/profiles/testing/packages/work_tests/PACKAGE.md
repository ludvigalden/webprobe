---
description: >-
  Writing browser work tests as webprobe documents — assertion journeys,
  sign-in through consumer-supplied providers, viewport matrices,
  computed-style and geometry checks, region screenshots, guards and
  waits, and fail-closed reading of results. Draft spec: the webprobe
  binary does not exist yet.
binds_to_depth: main...
agents:
  webprobe_verifier:
    description: >-
      PENDING — the webprobe binary does not exist yet. Confirms or
      refutes a claimed UI behaviour by writing a webprobe document that
      checks it, vetting it with `webprobe vet`, piping it unpiped to
      `webprobe run`, and reporting every FAIL and error line, the
      checks-executed count, the elision line, the resolved class and the
      literal exit code. Only exit 0 with at least one executed check is
      "verified"; exit 1 is "refuted"; any other code, including a
      vacuous run (exit 5), is "not verified" or "not run", never a pass.
    agent_depth: objective
---

# Work tests with webprobe (draft spec)

**Status: draft spec.** webprobe is designed but not built. The design
is settled, but verb, flag, node and field spellings may still change
during implementation. The documents here are patterns, not tested
inputs, and no webprobe run can be cited as evidence until the binary
exists and the run actually happened.

A work test is a webprobe document whose checks state what must hold.
Each check prints one `ok`, `FAIL` or `warn` line, and the exit code is
the verdict. Write one document per journey, label every check so a
FAIL line reads on its own, and run `webprobe vet` first: an invalid
document is refused before any browser is requested.

This profile builds on the usage profile, which defines the CLI, the
document vocabulary, browser classes, exit codes and providers. The
pages below cover how to use them for testing.

Read on demand:

- journeys with captures, labelled checks, negative legs and response checks — `reference/assertion_journeys.md`
- sign-in and one-time codes through providers the consumer supplies — `reference/auth_and_providers.md`
- width, colour-scheme and motion matrices — `reference/viewport_matrices.md`
- computed-style, geometry and overflow checks — `reference/computed_style_checks.md`
- page, element and region screenshots, and pixel reads — `reference/region_screenshots.md`
- background guards, condition waits, the capped duration wait, and elision discipline — `reference/guards_and_waits.md`
- what makes a run pass, fail, error or count as vacuous, and how to report it — `reference/fail_closed_expectations.md`

To run work tests from a vitest suite instead of the CLI, use the
`@ludvigalden/webprobe-vitest` package (not yet published; see the
usage profile's `js_packages.md`). A vitest suite built on it is a work
test in its own right.

Pattern documents (draft illustrations) are in `examples/`:
`sign_in_journey.kdl` and `width_matrix_style.kdl`.
