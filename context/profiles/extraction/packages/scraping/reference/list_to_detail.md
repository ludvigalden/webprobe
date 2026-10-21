# List-to-detail loops (draft)

Read a list of links, then visit each one and read its detail.

```kdl
list "css=article a.title" { field text; field href attr=href } as=items
each "${items}" as=item limit=20 {
  goto "${item.href}"
  text "css=main h1" as=heading show=value
}
```

- `each` always takes a `limit`; there are no unbounded loops.
- Each visited page's reads are reported with the loop index.
- A detail page that fails to load is an execution error for that
  iteration and is reported; it does not silently shrink the result.
- Keep the loop on `light` unless a detail read needs layout.
