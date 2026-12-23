# Viewport matrices

A `matrix` runs its body once per cell of the cross product of its
axes. Each axis binds a read-only variable inside the body, and every
result line carries the cell in its path, for example
`page/widths/{width=320}/expect:6`.

```kdl
matrix label="widths" {
    axis width 320 768 1280 1920
    page {
        viewport "${width}" 900
        goto "/"
        overflow-x as=ov
        expect "${ov.scroll-width}" le "${ov.client-width}" label="no horizontal overflow"
    }
}
```

- **Axes are just names and values.** The matrix sets nothing by
  itself: steps in the body apply each axis — `viewport` for widths,
  heights and `dpr=`, `emulate` for `color-scheme=`, `reduced-motion=`,
  `locale=` and `timezone=`. `locale=` sets how the page writes dates and
  numbers (`Intl`), not `navigator.language`: for a page that picks its
  language, give the `context` an `identity accept-language=`.
- **Every axis must be read.** An axis that no step in the body
  references is refused at vet; it would multiply cells that test
  nothing.
- **Where a matrix sits.** Under `probe` or `context` its body is
  pages; inside a page its body is steps.
- **Cells are expanded before the lease.** The full set of cells is
  known at vet; `webprobe explain`, which will list it, is not built
  yet. An axis writes literal values, so a `${…}` in it is refused
  (`axis-not-literal`).
- **An axis may read its values from a file.** `axis id
  from="${routes.ids}"` takes them from a host read bound earlier
  (`read-file "routes.json" format=json as=routes`, a `const-from` with
  `json-path=`, a `format=lines` read or a `glob`): vet reads the file
  under the root, fans the cells out and counts them against the loop
  ceiling, and the run uses the same values from the same read. The
  value must be a non-empty list of strings, numbers or booleans. A
  value only the run can know (a page read, a `fetch`) is refused.
- **All cells run.** A FAIL or an execution error ends only its own
  cell; the remaining cells still run, and the summary reports per
  cell. An infrastructure failure ends the whole run.
- **`--bail` is opt-in.** With `--bail`, the first non-passing cell
  ends the run; every cell left unrun is listed as a skipped-cell
  elision. A bailed run already holds a FAIL or an error, so it can
  never exit 0.
- **Vacuity is judged per run.** A cell whose checks were all skipped
  is shown in its cell summary, but only the run as a whole can be
  vacuous (exit 5).
- **Layout needs full.** Width-dependent checks read layout, and
  `emulate color-scheme=`, `reduced-motion=` and `media=` are not
  applied by the light engine, so most matrices run on full.
