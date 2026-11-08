---
description: >-
  Importable recipe fragments for recurring browser work-test shapes —
  the per-route accessibility state sweep, typography from a design
  token, viewport reflow and player geometry, the keyboard focus
  journey, origin header policy, and the network-leak guard. A consumer
  document imports a recipe file, includes its fragment, and binds the
  fragment's inputs from its own `param`s; every fragment accepts at
  `webprobe vet` against the shipped schema.
binds_to_depth: main...
agents:
  webprobe_recipe_binder:
    description: >-
      Reuses a shipped recipe instead of hand-writing a recurring work
      test: copies the recipe file into the consumer tree, imports it
      from the document, includes the fragment, binds every input from a
      `param` (so `--set` overrides it), and records which recipe and
      binding produced each check. When a recipe names an S14 dependency
      (custom-property read, response-header capture, the external
      request guard), the agent keeps the sanctioned binding instead of
      an `eval` workaround and names the dependency in its report.
    agent_depth: objective
---

# Recipes: importable work-test fragments

The six recipe files beside this page are fragment documents: each
holds one or more `fragment` declarations whose free variables are the
recipe's inputs. A consumer document imports the file and includes the
fragment, binding every input:

```text
import "recipes/a11y_state_sweep.kdl" as=recipes
page {
    include recipes.a11y-state-sweep as=sweep {
        input path "/"
        input heading "role=heading[level=1]"
        input expected "Member portal"
    }
}
```

Inputs bind from `param`s so `--set` overrides them at the command
line. Captures the fragment binds (`as=` inside it) export through the
include's own `as=` name, so a journey can check
`"${sweep.heading-text}"` afterwards.

Every recipe accepts at `webprobe vet`; the fragment files under
`tests/fixtures/vet/accept/recipes/` in the webprobe repository mirror
them so the vet suite proves it on every run. Read on demand:

- what each recipe checks, its inputs, its class needs and its S14 dependencies — `reference/recipe_catalog.md`

Two recipes name a dependency on later verb work rather than
workarounds: typography binds the token value through an input until a
custom-property read exists, and the network-leak guard installs an
aborting route until `guard external=block` has an executor. Never
replace either with an `eval` step; the recipes stay expressible
without it.
