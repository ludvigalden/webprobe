---
description: >-
  Writing browser work tests as webprobe documents — assertion journeys,
  consumer-provided auth and OTP, viewport matrices, computed-style checks,
  region screenshots, and fail-closed expectations. Draft spec.
binds_to_depth: main...
agents:
  webprobe_verifier:
    description: >-
      PENDING — the webprobe binary does not exist yet. Confirms or refutes
      a claimed UI behaviour by writing a webprobe document for it, piping
      it to `webprobe run`, and reporting every check line, the elisions,
      and the literal exit code; a non-zero or vacuous run is reported as
      "not verified", never as a pass.
    agent_depth: objective
---

# Work tests with webprobe (draft spec)

**Status: draft spec.** The tool is not built; documents here are
patterns for the draft vocabulary, not tested inputs.

A work test is a webprobe document whose `expect` steps state what must
hold. Each `expect` prints one `ok` or `FAIL` line; the exit code is the
verdict. Write one document per journey, label every check so a FAIL
line reads on its own, and let `webprobe vet` refuse the document before
any browser is requested.

Read on demand:

- journeys with captures, labelled checks, and negative legs — `reference/assertion_journeys.md`
- sign-in and OTP through providers the consumer supplies — `reference/auth_and_providers.md`
- width, colour-scheme, and motion matrices — `reference/viewport_matrices.md`
- computed-style, geometry, and overflow checks — `reference/computed_style_checks.md`
- page, element, and region screenshots — `reference/region_screenshots.md`
- what makes a run pass, fail, or count as vacuous — `reference/fail_closed_expectations.md`

To run work tests from a vitest suite instead of the CLI, use the
`@ludvigalden/webprobe-vitest` package (not yet published; see the
usage profile's `js_packages.md`).

Pattern documents (draft) are in `examples/`:
`sign_in_journey.kdl`, `width_matrix_style.kdl`.
