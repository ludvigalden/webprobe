# Migrating Playwright-style locators

Playwright's `getByRole` / `getByLabel` / `getByText` match
**case-insensitively by substring by default**; only `exact: true`
makes them exact. webprobe's default is the opposite: names, labels
and text match **exactly**, case-sensitively, over the whole string —
and a locator that matches nothing, or more than one element without
`~<n>`, is an execution error (exit 3), never a silent first match.
A journey ported without touching its locators therefore fails loudly
at the first lookup that relied on the loose default. That is
deliberate: the migration makes every implicit substring an explicit
choice.

Nor does a step wait. Playwright's `click` and `fill` wait for their
element; webprobe's end `locator-zero` at once when it is not there yet,
whatever `timeout-ms` says. Where the page draws the element after its
load, put `wait <locator> visible` before the step.

## The mapping

| Playwright                                                | webprobe                         | Note                                   |
| --------------------------------------------------------- | -------------------------------- | -------------------------------------- |
| `getByRole("button", { name: "Send code" })`              | `role=button[name~="Send code"]` | substring default becomes `~=`         |
| `getByRole("button", { name: "Send code", exact: true })` | `role=button[name="Send code"]`  | already exact: plain `=`               |
| `getByRole("status")`                                     | `role=status`                    | no name matcher to migrate             |
| `getByLabel("Email")`                                     | `label~="Email"`                 | substring default becomes `~=`         |
| `getByLabel("Email", { exact: true })`                    | `label="Email"`                  | already exact                          |
| `getByText("code sent")`                                  | `text "css=…"`, then `contains`  | see below: `text~=` matches ancestors  |
| `.first()` / `.nth(i)`                                    | a trailing `~1` / `~<i+1>`       | picks the n-th match in document order |
| `locator("#id")`, `getByTestId("x")`                      | `css=#id`, `testid=x`            | unchanged                              |

`~=` matching is case-insensitive and whitespace-normalised on both
sides, so a migrated substring lookup behaves like the Playwright
original. Tightening `~=` back to `=` is a per-lookup decision: exact
is the cheaper, stricter default, and ambiguity is always reported
with the match count so `~<n>` can disambiguate.

`getByText` is the one that does not carry over. Playwright picks the
innermost element; `text~="code sent"` matches every ancestor up to
`body` too, so on an ordinary page it is ambiguous. Read an element by
its role or `css=` and compare (`text "role=status" as=said`, then
`expect "${said}" contains "code sent"`), or wait for it with `wait-text`.
`text="…"` with the whole text matches one element where no ancestor
holds that text alone.

## How much this touches

In the design corpus's journey suites, the accessibility lookups
split roughly as follows:

- Over 150 `getByRole` uses, most of them carrying a name. Of the
  named ones, fewer than half already spell `exact: true` (migrate to
  `name="…"`); the rest rely on the substring default (must become
  `[name~="…"]`). A small share match the role alone.
- Over 100 `getByLabel` uses, nearly all relying on the substring
  default (must become `label~=`); only a handful spell `exact: true`
  (migrate to `label=`).

So about seven in ten lookups depended on the loose default. A mechanical
`~=` migration preserves every `role=` and `label=` one; each can be tightened to
`=` where the string is the whole name or label.

## Class semantics to know while porting

- **Live regions have no accessible name.** On both classes, a
  `role=status` or `role=alert` element's accessible name is empty —
  its text is not computed into a name — so
  `role=status[name~="code sent"]` matches zero elements on either
  class. Address live-region content through the unnamed role plus a
  read (`text "role=status"`) or through a `text=` locator, never
  through a name predicate.
- **Spell real ARIA role tokens.** The two engines answer a non-ARIA
  role token differently by construction: the light engine emits the
  token verbatim, the full engine remaps it to `generic`. Every role
  the corpus uses is a real ARIA role and resolves identically on both
  classes; a made-up token would not.
- **Role and label locators run on both classes**, resolved over the
  accessibility tree with matching in webprobe itself, verified
  cross-class with zero resolution differences on the corpus journey
  locator set.
