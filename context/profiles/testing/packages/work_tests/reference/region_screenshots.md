# Region screenshots

Screenshots and pixel reads need the full class; under `class light`
they are refused at vet (exit 2), because the light engine does not
render real pixels.

Each `screenshot` names exactly one scope:

| Form                                  | Captures                                                       |
| ------------------------------------- | -------------------------------------------------------------- |
| `screenshot scope=viewport`           | the visible viewport                                           |
| `screenshot scope=full`               | the whole scrollable page                                      |
| `screenshot target=<locator>`         | one element                                                    |
| `screenshot { rect <x> <y> <w> <h> }` | a rectangle in page coordinates                                |

```kdl
box "testid=nav-pill" as=b
screenshot as=shot show=path {
    rect "${b.x}" "${b.y}" "${b.width}" "${b.height}"
}
```

A `box` counts from the window and a `rect` from the page, so the two agree
only while the page stands at its top: a click may have scrolled it. For one
element use `target=`, which is right wherever the page stands.

- **Mask what changes.** A `mask <locator>…` child covers volatile
  regions (timestamps, avatars) in the image. What moves
  as the picture is taken is pictured again, and what a script moves without
  end is covered where it was each time, and all between; one that jumps
  away and back within a picture can still show, so stop such a script, or
  `hide` the element. Hold a CSS animation with `animations=disabled`. In a frame the
  page has rotated, neither a mask nor `target=` finds its place.
- **Freeze what animates.** `animations=disabled` holds CSS animations
  and transitions at their non-animated state for the capture and
  releases them after it, so repeated captures of an animating page
  are pixel-identical. The freeze is browser-injected — no page script
  runs and no page CSP is consulted — and needs the full class.
- **Prepare the surface.** `hide <locator>…` makes elements invisible,
  each leaving its place empty, and `remove <locator>…` takes them out of
  the page, so what follows moves up, before the shot —
  for example a cookie banner, or text over the surface you want to
  photograph. Add `optional=#true` when the element may be absent; the
  miss is then a counted elision, not an error.
- **What scrolls is scrolled.** `target=` brings the element into view
  inside a container that has scrolled it out, and leaves it there. One
  larger than its container is shown from where it starts.
- **Left of the page there is nothing to shoot.** What an area has there is
  white. One that lies there wholly, or on a page that scrolls to the left
  (written right to left), is `screenshot-failed`: scroll there and take
  `scope=viewport`.
- **Where shots go.** Every shot is written to the run directory's
  `shots/`; `show=path` prints the path in text output.
- **Capture errors are errors.** A screenshot that cannot be taken is
  an execution error (exit 3), never a warning.
- **A screenshot is evidence, not a check.** It never makes a run pass
  on its own; pair it with at least one `expect`.

## Pixel reads

`pixels <image> sample|contrast|dominant|luminance` analyses a captured
shot: `sample` reads a colour, `contrast` computes a WCAG contrast ratio,
`dominant` finds the most common colour, and `luminance` reads the WCAG
relative luminance (0 black to 1 white). `at=` is the sampled point as
`x,y` in CSS pixels, whatever `dpr` the shot was taken at (an image of
another run is read by its own pixels); `fg=` and `bg=` (for `contrast`) are colours spelled
`#rgb`, `#rrggbb` or `rgb(r, g, b)`. Assert on the result with `expect` —
`sample` answers `rgb(r, g, b)`, `contrast` the ratio, `luminance` a
number with four decimals.

`luminance` answers for what it is given: with `fg=` it is that colour's
luminance (the image must still decode); with `at="x,y"` it is that
pixel's; with `at="x,y,width,height"` it is the mean of the region's
pixel luminances; with neither it is the whole shot's mean. The mean is
the effective background of text over a canvas or an image, where no
computed style names it: screenshot the region with the text hidden
(`hide` the text element), read its `luminance`, and `expect` a bound on
it (`lt "0.18"` for a dark ground that light text reads on). A point or region
past the shot is `pixels-out-of-range`. A `pixels` step over a shot that was not produced is an
execution error, never a no-op.

Visual diffing against stored baseline images is not part of the first
release: there is no `diff` operation and no baseline store.
