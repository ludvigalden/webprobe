# Light-class preference

The full class rule and the per-step list are in the usage
profile's `browser_classes.md`.

## Start with light

Extraction rarely needs layout, so start with `class light`. Light
reserves less memory and CPU than full, so it is admitted sooner when
the host is busy. It covers navigation, element-targeted clicks and
fills, DOM reads (`text`, `attr`, `html`, `value`, `count`, `list`),
condition waits, cookie and storage reads, console capture and response
inspection.

Light is never chosen for you. A document without a `class` header runs
on full, and there is no automatic mode. Declaring light is the
author's statement that the document needs no layout or paint.

## Escalate to full

Change the declaration to `class full`, or drop it, when the document
needs:

- screenshots or pixel reads;
- computed style, element boxes, overflow, natural image size or layout
  shift, including a `list` field of kind `style`;
- hover, touch, wheel or coordinate input;
- popups (`popup` blocks), frame-scoped locators (`in-frame`) or
  service-worker policy (`service-workers`), none of which the light
  engine supports;
- a failing CSP guard (`guard csp-violation=fail`): light reports no
  CSP violations;
- `init-script`, which runs page script whose effects webprobe cannot
  see (`eval` runs under light inside the layout tripwire, but a
  layout read inside it refuses the step);
- applied colour-scheme, reduced-motion or media emulation.

Under `class light`, any of these is refused at vet with exit 2, and
the refusal names the step. Light accepts layout queries without
computing layout, so a light run would return made-up geometry; the
refusal exists so that never reaches a capture.

`webprobe run --class full` runs a light document on full without
editing it, for example to compare the two. The class actually used is
printed with the source of the decision.

## No silent switching

webprobe never downgrades full to light, never upgrades light to full,
and never falls back. If the host cannot provide the declared class,
for example because no working light engine is installed, the run ends
with an infrastructure exit (4) that names the missing backend. It does
not quietly retry on the other class.

A document has one class for the whole run. One that both extracts and
takes screenshots runs on full.
