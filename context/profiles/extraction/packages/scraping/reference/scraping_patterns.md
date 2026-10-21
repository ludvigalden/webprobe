# Scraping patterns (draft spec)

This page is a draft spec: webprobe is not built yet, and spellings may
change. The read steps, locators and `show=` values are defined in the
usage profile's `document_anatomy.md`.

## Reads

| Step                                  | Captures                                 |
| ------------------------------------- | ---------------------------------------- |
| `url`, `title`                        | the page's URL or title                  |
| `text <locator>`                      | the element's whitespace-normalised text |
| `attr <locator> <name>`               | one attribute                            |
| `html <locator>`                      | the element's inner HTML                 |
| `value <locator>`                     | a form control's value                   |
| `count <locator>`                     | how many elements match, zero included   |
| `list <locator> [limit=] { field … }` | one record per match, with named fields  |

A `list` field is `field <name> <kind> [<attribute>] [of=<locator>]`,
where the kind is `text`, `attr`, `html` or `value` (`style` also
exists, but needs full). `of=` reads the field from a sub-element of
each match instead of the match itself.

```kdl
list "css=nav a" as=links show=table {
    field label text
    field href attr "href"
}
expect "${links.count}" gt 0 label="navigation links found"
```

## Every scrape carries a check

Captures are not checks. A document whose only steps are reads is
refused at vet with exit 2, before any browser is leased. Add at least
one check that the content you came for is really there; the usual one
is that a list or count is not empty. A scrape that returns empty lists
from a broken page must not pass, so a dump with no claim attached
never exits 0.

## Locators

- `count` and `list` accept any number of matches, including zero.
- Single-value reads (`text`, `attr`, `html`, `value`) need exactly one
  match. Zero matches or several matches is an execution error; pick
  the n-th match with a trailing `~<n>` (1-based).
- Names and text match exactly by default. Use `~=` for a substring and
  `/…/` for a regular expression, so a near miss fails loudly instead of
  silently matching something else.

## Wait for content, not time

Navigation returns at `load` by default. Before reading content that
the page renders on the client, wait on a condition: `wait <locator>
attached` (or `visible`), `wait-network-idle quiet-ms=<ms>`, or
`retry-until` around a read. How to tell which a page needs is in
`rendering_models.md`. A fixed delay is a last resort: `wait-at-least
<ms> reason="…"` is capped and counted as an elision.

## Obstructions

To read past a cookie banner or overlay, remove it first with `remove
<locator>` or `hide <locator>`. Add `optional=#true` when the overlay
may be absent; a miss is then a counted `warn` rather than an error.

## Presentation

`show=` chooses how a capture prints in text output: `value` for
scalars, `table` for lists, `json` for structured captures, `none` to
keep it out of the text stream. It does not change what the run
directory or the `json` and `ndjson` encodings record. Use `--format
json` when a caller wants every capture in one parse.
