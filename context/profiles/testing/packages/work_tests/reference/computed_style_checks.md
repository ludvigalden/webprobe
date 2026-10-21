# Computed-style and geometry checks (draft)

These checks read layout, so they require `browser full`. On the light
class the values would be placeholders, and `vet` refuses a light
document that uses them.

| Step | Captures |
|---|---|
| `style <locator> <prop>…` | the computed value of each listed property, e.g. `${btn.color}` |
| `box <locator>` | `x`, `y`, `width`, `height` of the element's box |
| `overflow-x` | `scroll-width` and `inner-width` of the page |

Patterns:

- **No horizontal overflow at every width:**
  `overflow-x as=ov` then
  `expect "${ov.scroll-width}" le "${ov.inner-width}"` inside a width matrix.
- **Token colours:** compare computed `color` or `background-color`
  against the exact `rgb(...)` string.
- **Sizes with tolerance:** `expect "${b.height}" approx 40 tol=1`
  (the tolerance property is still being defined).
- **Fonts:** wait for fonts before reading `font-family` (a draft
  `goto` option).
