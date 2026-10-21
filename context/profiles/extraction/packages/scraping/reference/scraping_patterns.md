# Scraping patterns (draft)

| Step | Captures |
|---|---|
| `text <locator>` | the element's text |
| `attr <locator> <name>` | one attribute |
| `html <locator>` | inner HTML |
| `value <locator>` | a form control's value |
| `count <locator>` | how many elements match |
| `list <locator> { field … }` | one record per match, with named fields |

```kdl
list "css=nav a" { field text; field href attr=href } as=links show=table
```

- Locators that match several elements are fine for `count` and `list`;
  single-value reads need a unique match or an ordinal `~<n>`.
- Wait for content, not time: `goto … wait-until=network-idle` (draft)
  or `wait <locator> attached` before reading client-rendered content.
  For pages that render on the client, compare a raw read with a
  hydrated read to decide which wait the page needs.
- Remove obstructing overlays before reading when they hide content
  (the removal step is still being defined).
- Present with `show=`: `value` for scalars, `table` for lists, `json`
  for structured captures.
