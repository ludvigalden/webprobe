# Counting and text extraction

This page describes the executing CLI; the exit codes it refers to are defined in the usage profile's
`exit_codes.md`.

## Counting

`count <locator> as=n` captures an integer. Zero matches is a value,
not an error, so a count is the safe way to ask "is anything there?".
Pair it with a check whenever an empty page must not pass:

```kdl
count "css=article" as=n show=value
expect "${n}" ge 1 label="at least one article"
```

A list carries its own count: `expect "${items.count}" gt 0`.
`optional=#true` is refused on `count` and `list`, because there is no
miss to absorb.

## Text reads

`text` is the element's `textContent` with whitespace normalised and
script and style content left out. It means the same on both browser
classes; it is not the layout-dependent `innerText`. Compare it with
`eq`, `contains`, `starts-with`, `matches` and the other operators, or
capture it for output.

## Absent targets

A single-value read (`text`, `attr`, `html`, `value`) whose locator
matches nothing is an execution error, exit 3. It is never a null or
empty capture, and never a FAIL. For `attr`, an element that exists but
lacks the attribute is an error too. The error stops the rest of that
page, so later steps never run on a value that was never read.

When absence is a legitimate outcome, say so:

- `optional=#true` on the read turns a miss into a counted `warn` and
  leaves the variable unset. Using an unset variable later, in a check,
  a condition or a template, is itself an error, never an empty string.
- Or count first and branch, since zero is a value:

```kdl
count "css=.price" as=prices
if "${prices}" gt 0 {
    text "css=.price" as=price show=value
}
```

Several matches on a single-value read is also an error. Pick one with
a trailing `~<n>`, or use `list`.

## Empty results never pass

A document with no check is refused at vet, exit 2, unless it declares
`purpose extract` and holds a required capture. A run whose checks all
went unexecuted, for example because every check sat inside a loop
over an empty list, exits 5; so does an extract run whose captures all
sat in untaken branches. `min=<n>` on `count` and `list` turns a result
below `n` into the error `capture-below-min` (exit 3). None of these is
ever a success with empty data.
