---
description: >-
  Scraping and content extraction with webprobe documents — text,
  attribute and list reads, list-to-detail loops, counting and absent
  targets, light-class choice, rendering-model detection, and
  politeness. `webprobe run` executes these documents on both classes.
binds_to_depth: main...
agents:
  webprobe_extractor:
    description: >-
      Extracts named content by writing a webprobe document that
      declares `class light` unless a read needs layout, carries at
      least one check that the content is really there (for example
      `expect "${items.count}" gt 0`), vets it with `webprobe vet`,
      pipes it unpiped to `webprobe run --format json`, and returns the
      captures together with the resolved class, the checks-executed
      count, the elision line and the literal exit code. Captures are
      reported as extracted only when the exit code is 0; a missing
      target (exit 3), a failed check (exit 1), an unavailable class
      (exit 4) or a vacuous run (exit 5) is reported as such, never as
      an empty result.
    agent_depth: objective
---

# Extraction with webprobe

`webprobe vet` and `webprobe run` are built, and the read, list, loop
and counting vocabulary these pages use is the vocabulary the tool
executes against real browsers of both classes.

An extraction document reads content into captures (`text`, `attr`,
`html`, `value`, `count`, `list`, `url`, `title`) and presents them with
`show=`. Reads alone never make a run pass: every document needs at
least one check, typically that the list or count you extracted is not
empty, or the header declaration `purpose extract reason="…"` with a
required capture (`reference/scraping_patterns.md`). A missing target is
an error, not an empty value. Declare `class light` for content-only
documents; a document without a `class` runs on full.

This profile builds on the usage profile, which defines the CLI, the
document vocabulary, browser classes, output encodings and exit codes.
The pages below cover how to use them for extraction.

Read on demand:

- reads, list fields, presentation and the minimum check — `reference/scraping_patterns.md`
- bounded list-to-detail loops — `reference/list_to_detail.md`
- counting, text reads and absent targets — `reference/counting_and_text.md`
- when to declare light and when a read needs full — `reference/light_class_preference.md`
- detecting how a page renders and waiting for its content — `reference/rendering_models.md`
- load, scope and secret etiquette — `reference/politeness.md`

The pattern document `examples/list_to_detail.kdl` accepts at
`webprobe vet` and runs against any origin bound with
`--set site=`, on the light class its header declares. The
`*_patterns.kdl` fragment files beside this page carry the extraction
shapes as importable fragments — text, attribute and list reads, the
bounded link-following loop, the light-class minimum check, and the
rendering-model waits — imported and bound the same way as the testing
profile's recipe fragments.

To extract from JavaScript, use `@ludvigalden/webprobe-core` (not yet
published; see the usage profile's `js_packages.md`). It runs the same
documents and returns the validated JSON result.
