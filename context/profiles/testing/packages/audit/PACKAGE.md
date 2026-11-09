---
description: >-
  The bundled audit battery: one runnable document that composes the
  recurring checks — the axe accessibility audit, origin header policy
  over the captured response headers, a console-clean read, an overflow
  sweep across viewport widths, and animation-frozen captures — into a
  single lease and a single structured verdict. A consumer copies the
  document, binds its params from the command line, and reads one
  verdict: one `expect-fields` row per battery leg.
binds_to_depth: main...
agents:
  webprobe_audit_runner:
    description: >-
      Runs the bundled audit battery instead of assembling ad-hoc
      checks: copies the battery document into the consumer tree,
      points `--root` at a directory holding `site/` (or edits the
      `serve` line to the consumer's own origin), binds every param
      (`path`, `expected-csp`, `sample-at`) from a `--set` flag, runs
      `webprobe run` once, and reports the run's exit code with the
      verdict rows — a FAIL names the battery leg that failed. Never
      splits the battery into several runs; one lease, one verdict is
      the package's contract.
    agent_depth: objective
---

# Audit: the bundled battery, one lease, one verdict

The `battery.kdl` document beside this page is the whole audit: copy
it, run it, read one verdict. It vets standalone (`webprobe vet`,
exit 0) and every leg composes verbs the built tool already ships —
no leg is an `eval`.

```text
webprobe run --root <dir-holding-site/> \
    --set path=index.html \
    --set expected-csp="default-src 'self'" \
    --set sample-at=50,50 < battery.kdl
```

| Param          | Binds                                                    |
| -------------- | -------------------------------------------------------- |
| `path`         | the audited route under the served site (`index.html`)   |
| `expected-csp` | the exact `Content-Security-Policy` the origin must send |
| `sample-at`    | the `x,y` point the frozen captures are compared at      |

The battery serves its own origin (`serve "site"` with a pinned CSP);
a consumer with a live origin replaces the `serve` line with `base`
and drops the `site/` directory. Point `sample-at` at something that
animates — a spinner, a carousel — so the frozen-capture pair is
evidence and not vacuous; on a fully static page the pair still proves
repeated captures agree. The axe tag set (`wcag2a,wcag2aa`) and the
overflow widths (`1280 768 375`) are edited in the copy, not bound by
params.

The battery must be able to fail: run it against a copy of the route
with a planted violation (an unlabelled input, a missing `alt`) and
the verdict row `a11y` FAILs, the run exits 1, and `webprobe diff`
between the clean and planted runs names the moved row. The per-leg
deep dives behind each battery leg are the `recipes` package's
fragments; the catalog there says which recipe each leg composes.
