# Scraping patterns

The read steps, locators and `show=` values are defined in the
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

A caller that wants the capture and no claim, such as a fetch that
hands the structured result to another program, says so in the header
instead of inventing a check that cannot fail:

```kdl
probe "listing" {
    class light
    purpose extract reason="structured capture, no assertion"
    page {
        goto "https://shop.example/list"
        list "css=.item" as=items min=1 {
            field name text
            field href attr "href"
        }
        expect "${items[0].href}" ne "" label="the fields were found"
    }
}
```

`purpose extract` replaces the check with a required capture, and
names its `reason=` (vet refuses one without as `extract-without-reason`).
The document must hold a content read with `as=` (`text`, `html`,
`value`, `natural`, `attr`, `list`, `count`, `title`, `url`), a
`download`, a `screenshot as=` or an `http save-body=#true`, none of
them `optional`, or vet refuses it as `extract-no-capture`. The
environmental reads (`console`, `stability`, `cookies`, `storage`) are
no captures. A run exits 0 only when a required capture executed, and
exits 5 when every capture sat in an untaken branch or an empty loop,
whatever checks ran. An `http save-body=#true` counts only on a 2xx
answer.

Put `min=<n>` on the `list` or `count` of every scrape: a result below
`n` is the error `capture-below-min` (exit 3), so an empty list from a
page that changed shape is never a quiet success. It counts rows, not what
is in them: a field whose element is gone is the empty string, so check one
that must be there, as above. Without `min=`, zero
is still a value. Checks may stand beside the captures and can fail
them, but never count as one.

For a paginated list, accumulate the pages into one list: inside a
`repeat`, write `list "<rows>" append-to=all append-limit=<n> { field
... }`, then step to the next page with the `next-page` fragment of
`link_follow_patterns.kdl` and end the loop with `until
"${step.more}" lt 1`. The `repeat` count is the page bound and
`append-limit` the row bound (required, at most 10,000); past it the
default `append-overflow=fail` stops the run with `append-overflow`,
and `elide` keeps the first rows and declares the cut. `min=` on that
`list` applies to each page, so check the total after the loop with
`expect "${all}" count-eq <n>`. `${all}` is readable after the loop.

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
