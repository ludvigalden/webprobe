# List-to-detail loops (draft spec)

This page is a draft spec: webprobe is not built yet, and spellings may
change. The full pattern document is `examples/list_to_detail.kdl`.

Read a list of links, check that it is not empty, then visit each link
and read its detail:

```kdl
list "css=article a.title" as=items show=table {
    field title text
    field href attr "href"
}
expect "${items.count}" gt 0 label="archive links were found"
each "${items}" as=item limit=20 overflow=elide {
    goto "${item.href}"
    text "css=main h1" as=heading show=value
    expect "${heading}" ne "" label="detail page has a heading"
}
```

## Bounds

- `each` always takes `limit=`; there are no unbounded loops. The list
  is fixed when the loop starts.
- `overflow=` says what happens when the list is longer than the limit.
  `fail`, the default, makes the extra length a FAIL that names the real
  count. `elide` visits the first `limit` items and declares the rest as
  an elision in the output. Neither truncates silently.
- `list` also takes `limit=` to cap how many records it reads.
- `repeat <n>` with an `until` condition is the other bounded loop, for
  paging through "next" links up to a fixed number of pages.

## What each iteration reports

- Every step in the body reports with its loop index in the step path,
  so a FAIL line says which item it came from.
- A detail page that fails to load, or a detail read whose target is
  missing, is an execution error. It stops that page, so the result is
  reported as an error and never silently shrinks.
- A loop over an empty list runs zero times. If the loop held the only
  checks, the run exits 5. Check the list's count before the loop so an
  empty list is a FAIL with a clear label instead.

## Class

Keep the loop on `class light` unless a detail read needs layout. On
light, a context holds a single page, so the loop navigates that one
page from item to item rather than opening a page per item.
