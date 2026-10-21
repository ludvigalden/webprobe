# Browser classes (draft)

| Class | Engine | Use it for |
|---|---|---|
| `light` | a DOM-and-JS browser with no layout or paint | navigation, extraction, counting, state waits, response, cookie, and console inspection |
| `full` | a rendering browser | anything that depends on layout or pixels: computed style, geometry, overflow, screenshots, pixel analysis, layout shift |

Prefer `light` when the document only reads content: it is cheaper and
queues faster. Choose `full` whenever a result depends on layout.

## Why layout reads force full

The light engine does not refuse layout reads: `getComputedStyle`,
element boxes, and scroll widths return placeholder values from a
stand-in layout. A geometry check on light would therefore pass or fail
on made-up numbers. webprobe guards against this:

- a document declared `light` that uses a full-only step is refused by
  `vet`;
- any opaque script step (`eval`, a script predicate) needs `full` or an
  explicit class declaration, because webprobe cannot see whether the
  script reads layout;
- pointer input on light dispatches on the DOM element, not at
  coordinates, because coordinates come from the stand-in layout.

## No silent downgrade

If the requested class is unavailable, the run fails with an
infrastructure exit. webprobe never falls back from full to light, or
the other way round.
