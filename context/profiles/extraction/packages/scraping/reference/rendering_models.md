# Rendering models

The wait steps are defined in the usage profile's
`document_anatomy.md`.

`goto` returns when the page's `load` event fires. Whether the content
exists at that moment depends on how the page renders. Read too early
from a page that renders on the client and the locator matches nothing,
which is an execution error (exit 3), not an empty result. Detect the
rendering model once while authoring, then encode the matching wait.

## Detect: compare a raw read with a hydrated read

Read the same content twice: once with page scripts disabled, which is
what the server sent, and once with scripts running.

```kdl
probe "detect-rendering" {
    class full
    param url "https://shop.example.test/catalogue"
    page {
        emulate javascript=#false
        goto "${url}"
        count "css=.product" as=raw show=value
        emulate javascript=#true
        reload
        wait-network-idle quiet-ms=500
        count "css=.product" as=hydrated show=value
        expect "${hydrated}" ge 1 label="catalogue renders products"
    }
}
```

Run the detection on full. Light cannot disable page scripts, so vet
refuses `emulate javascript=` under `class light`. The waits it picks
work on both classes.

## Decide: one wait per model

| Raw vs hydrated                        | Model                                         | Wait before reading                                                                      |
| -------------------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------- |
| same content                           | server-rendered (including edge rendering)    | none beyond `goto`'s default `load`                                                      |
| raw empty, hydrated full               | client-rendered                               | `wait <content locator>~1 attached` (or `visible`) before the first read                   |
| raw has the shell, hydrated adds parts | hybrid: server shell with client-side islands | wait on a locator inside the island you read; shell content needs no wait                |
| hydrated grows over time               | client-rendered with late data                | `wait-network-idle quiet-ms=<ms>`, or `retry-until` around the read with a count `until` |

Prefer waiting on the element you are about to read. It is the most
direct evidence that the content is there; `~1` where the locator matches
several, since a wait takes one element. `wait-network-idle` suits
pages that keep fetching after the first paint. A fixed delay is not a
rendering wait: `wait-at-least` is capped and counted as an elision.

## Encode it

Put the wait in the extraction document, right after navigation, and
keep the check that proves the content arrived:

```kdl
goto "${url}"
wait "css=.product~1" attached
list "css=.product" as=products show=table {
    field name text of="css=h2"
    field price text of="css=.price"
}
expect "${products.count}" gt 0 label="products were read"
```

Every condition wait has a timeout. A wait that runs out is an
execution error (exit 3), so a page that never renders the content
fails loudly instead of yielding an empty list.
