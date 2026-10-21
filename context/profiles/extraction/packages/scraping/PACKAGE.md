---
description: >-
  Scraping and content extraction with webprobe documents — extraction
  patterns, list-to-detail loops, counting and text reads, light-class
  preference, and politeness. Draft spec.
binds_to_depth: main...
agents:
  webprobe_extractor:
    description: >-
      PENDING — the webprobe binary does not exist yet. Extracts named
      content from pages by writing a light-class webprobe document,
      piping it to `webprobe run --output json`, and returning the
      captures with the literal exit code; reports null or missing
      captures explicitly rather than as empty results.
    agent_depth: objective
---

# Extraction with webprobe (draft spec)

**Status: draft spec.** The tool is not built; documents here are
patterns for the draft vocabulary, not tested inputs.

An extraction document reads content into captures (`text`, `attr`,
`html`, `value`, `count`, `list`) and shows them (`show=value|json|table`).
Use `--output json` when the caller wants one parse of every capture.
Default to `browser light`; escalate to `full` only for layout or
pixels.

Read on demand:

- reads, lists of fields, and presentation — `reference/scraping_patterns.md`
- bounded list-to-detail loops — `reference/list_to_detail.md`
- counting, text reads, and absent targets — `reference/counting_and_text.md`
- when light suffices and when to escalate — `reference/light_class_preference.md`
- rate, scope, and load etiquette — `reference/politeness.md`

Pattern documents (draft): `examples/list_to_detail.kdl`.

To extract from JavaScript, `@ludvigalden/webprobe-core` (not yet
published; see the usage profile's `js_packages.md`) runs the same
documents and returns the validated JSON result.
