---
description: >-
  Writing browser work tests as webprobe documents — assertion journeys,
  sign-in through consumer-supplied providers, viewport matrices,
  computed-style and geometry checks, region screenshots, guards and
  waits, fail-closed reading of results, and importable recipe
  fragments for recurring shapes. `webprobe run` executes these
  documents on both classes; provider steps are served by the consumer's
  transports.
binds_to_depth: main...
agents:
  webprobe_verifier:
    description: >-
      Confirms or refutes a claimed UI behaviour by writing a webprobe
      document that checks it, vetting it with `webprobe vet`, piping it
      unpiped to `webprobe run`, and reporting every FAIL and error
      line, the checks-executed count, the elision line, the resolved
      class and the literal exit code. Only exit 0 with at least one
      executed check is "verified"; exit 1 is "refuted"; any other
      code, including a vacuous run (exit 5), is "not verified" or
      "not run", never a pass.
    agent_depth: objective
---

# Work tests with webprobe

`webprobe vet` and `webprobe run` are built, and the vocabulary these
pages use is the vocabulary the tool executes: navigation, interaction,
waits, computed-style and geometry reads, screenshots, guards,
matrices, control flow and captures are all proven by the tool's own
suites against real browsers of both classes. A `provider` step is
served by the consumer's own transports — a subprocess or the session's
callback channel (see the usage profile's `providers.md`).

Importable recipe fragments for recurring shapes — the state sweep,
typography-from-token, reflow and geometry, the keyboard journey,
header policy, the network-leak guard — live in the `recipes` package.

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
- porting Playwright-style locator lookups: the exact default, the `~=` migration, and the class semantics — `reference/migrating_from_playwright.md`

To run work tests from a vitest suite instead of the CLI, use the
`@ludvigalden/webprobe-vitest` package (not yet published; see the
usage profile's `js_packages.md`). A vitest suite built on it is a work
test in its own right.

Pattern documents are in `examples/`: `sign_in_journey.kdl` and
`width_matrix_style.kdl`; each accepts at `webprobe vet` and runs
against the origin its params name (`--set` binds them), on the class
its header declares. The `*_patterns.kdl` fragment files beside this
page carry the same shapes as importable fragments — the assertion
journey core, the viewport-matrix cell, computed style and geometry,
region and frozen-pair screenshots, the guard companion, and the
elision-discipline pair — bound the same way as the recipes package's
fragments.
