# Region screenshots (draft)

Screenshots require `browser full`.

| Scope | Captures |
|---|---|
| `viewport` | the visible viewport |
| `full` | the whole page |
| `<locator>` | one element |
| `rect=x,y,w,h` | a rectangle in page coordinates, often built from a `box` capture |

```kdl
box "slot=nav-pill" as=b
screenshot rect="${b.x},${b.y},${b.width},${b.height}" as=shot show=path
```

- Pre-mutations: `hide=<locator>` (visibility hidden) before the shot,
  for example to photograph the surface beneath text; removing
  third-party overlays is a separate step (still being defined).
- Shots are written under the run's artifact directory; the result line
  shows the path.
- A failed screenshot is an execution error, never a warning; webprobe
  does not swallow capture errors.
- Pixel checks on a shot (sample, contrast) are proposed, not decided.
