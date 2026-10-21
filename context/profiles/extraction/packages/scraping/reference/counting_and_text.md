# Counting and text extraction (draft)

- `count <locator> as=n` captures an integer; assert it with
  `expect "${n}" ge 1` when an empty page should not pass.
- `text` returns the element's text content; compare with `contains`
  or `eq` (draft operators), or capture it for output.
- **Absent targets.** Whether a read whose target does not exist is a
  FAIL or an execution error is still being defined. Until then, add an
  explicit `count` plus `expect … ge 1` before reads whose absence
  matters, so an empty result cannot pass silently.
- An extraction run that captured nothing is vacuous (exit 5), not a
  success with empty data.
