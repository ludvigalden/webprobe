# Document anatomy (draft)

A document has one root `run` node. Settings sit directly under it;
steps sit inside `page` blocks.

```kdl
run "name" {
  browser full                  // light | full; see browser_classes
  output text                   // text | ndjson | json
  verbosity steps               // quiet | steps | trace | debug
  base "https://app.example.test"
  let user "member@example.test"   // parameter; --set user=… overrides
  page {
    goto "/sign-in"
    // steps…
  }
}
```

## Steps (draft vocabulary)

| Group | Steps |
|---|---|
| Navigation | `goto`, `reload`, `back`, `forward`, `expect-url` |
| Waits | `wait <locator> visible|hidden|attached|detached|focused`, `wait-at-least <ms> reason="…"` (capped at 1000 ms by default, raisable in the header to at most 5000 ms with a reason; counted as an elision) |
| Interaction | `click`, `fill`, `press`, `hover`, `focus`, `scroll`, `select`, `check` |
| Reads | `text`, `attr`, `html`, `value`, `count`, `list`, `style`, `box`, `overflow-x`, `cookies` |
| Assertions | `expect <value> <op> <expected>` with `eq ne lt le gt ge approx contains matches in` |
| Evidence | `screenshot` (full, viewport, element, or `rect=x,y,w,h`) |
| Control | `if`, `each … limit=`, `retry-until … every= max=`, `group`, `print` |

Common properties: `as=<var>` captures a result, `label="…"` names the
reporting line, `timeout=`, and `optional=#true` (a miss becomes `warn`
and is counted, never silent).

## Variables

Captures are JSON values referenced as `${name}` or `${name.field}`.
Interpolation applies only inside string arguments; `expect` compares
typed values. Matrix axes (for example `${width}`) are read-only
variables. There are no unbounded loops and no user-defined functions;
reuse comes from importing KDL fragment documents.

## Locators (draft)

`testid=<id>`, `slot=<id>`, `css=<selector>`, `role=<role>[name="…"]`,
`label="…"`, `text="…"` (exact) and `text~="…"` (contains), each with
an optional 1-based ordinal `~<n>`. An action whose locator matches
more than one element without `~<n>` is refused as ambiguous; `count`
and `list` accept many matches.

Several steps and properties are still being defined. If `webprobe vet`
rejects a construct shown here, the construct is not in the schema.
