# Viewport matrices (draft)

A `matrix` fans the document's pages out over every combination of its
axes; each cell runs as its own pass, and every result line carries the
cell.

```kdl
matrix { width 320 768 1280 1920; scheme light dark }
```

- Axes are read-only variables: `${width}`, `${scheme}`.
- Draft axes: `width`, `height`, `viewport "WxH"`, `scheme`,
  `reduced-motion`, `dpr`.
- All cells run, and the summary reports per cell (draft). A skipped
  cell is an elision and is listed.
- Matrices need `full` whenever a check depends on layout, which
  width-dependent checks almost always do.
