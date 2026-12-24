# Computed-style and geometry checks

These reads depend on real layout, so they need the full class. A
document that declares `class light` and uses one is refused at vet
(exit 2): the light engine answers layout queries with placeholder
values, and a check on made-up numbers would pass or fail by accident
(see the usage profile's `browser_classes.md`). A document without a
`class` header already runs on full.

| Step                                | Captures                                                                                                          |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `style <locator> { props <name>… }` | a record of the listed computed properties, e.g. `${btn.background-color}`                                        |
| `box <locator>`                     | the element's box: `x`, `y`, `width`, `height` in CSS pixels                                                      |
| `overflow-x [<locator>]`            | `scroll-width`, `client-width`, `scroll-height` and `client-height` of the page, or of the given scroll container |
| `natural <locator>`                 | an image's natural (decoded) size                                                                                 |
| `cls`                               | the cumulative layout shift observed so far                                                                       |
| `stability-arm`                     | opens the jump window; jumps before it are dropped                                                                |
| `stability`                         | one row per element that jumped: `name`, `distance` (px), `frames`                                                |

`style` also takes `pseudo=before|after` to read a pseudo-element, and
`style` and `box` take `all=#true` to read every match instead of
exactly one.

An element that is not displayed has no box: `box` and `overflow-x`
read zeros from it, and a check that something is no wider than its
container holds over them. Put `wait <locator> visible` first.

`stability` needs no script from you: webprobe runs its own frame loop
that compares every element's box between animation frames. Without a
`stability-arm` step the window is the page's whole life; the read
drains it, so a second read reports only new jumps. An `elide` child
names the elements whose jumps are known noise, the video caption-box
case:

```kdl
stability as=jumps {
    elide "css=#caption-box"
}
expect "${jumps.count}" eq 0 label="nothing jumped but the caption box"
```

## Patterns

- **No horizontal overflow at any width.** Inside a width matrix:
  ```kdl
  overflow-x as=ov
  expect "${ov.scroll-width}" le "${ov.client-width}" label="no horizontal overflow"
  ```
  `overflow-x` binds a record, never a yes-or-no value, so compare its
  fields: `${ov.scroll-width}` against `${ov.client-width}` for the
  horizontal axis, `scroll-height` against `client-height` for the
  vertical one. With a locator, `overflow-x "css=.carousel" as=ov`
  binds the same four fields for that scroll container. A comparison
  against `${ov}` itself is refused at vet
  (`list-compare-mode`), and `expect-fields "${ov}"` checks one field
  per `is` row against a literal, such as `is scroll-width eq 300`.
- **Design-token colours.** Compare the computed `color` or
  `background-color` against the exact string the browser reports,
  such as `"rgb(31, 95, 153)"`.
- **Sizes.** `box` binds bare numbers, in CSS pixels; `style` binds what the
  browser says, unit and all, so compare that text (`expect
  "${s.font-size}" eq "16px"`). Use `approx` with `tol=` where sub-pixel rounding is expected:
  ```kdl
  box "role=button[name=\"Save\"]" as=b
  expect "${b.height}" approx 44 tol=0.5 label="save button height"
  ```
- **Several properties at once.** Capture one `style` record and check
  it with `expect-fields`, one row per property.
- **Fonts before font reads.** Put `wait-fonts` before reading
  `font-family` or measuring text, so the result does not depend on
  how fast a web font arrived.
- **Colour scheme and motion** come from `emulate color-scheme=` and
  `emulate reduced-motion=`, which are full-class settings; drive them
  from a matrix axis (see `viewport_matrices.md`).
