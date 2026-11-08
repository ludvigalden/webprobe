# Recipe catalog

One section per recipe: what it holds a route to, the inputs the
including document binds, the class it needs, and any dependency on
later verb work. Every input binds from a `param`; every fragment
accepts at `webprobe vet` on its own.

## a11y-state-sweep — `a11y_state_sweep.kdl`

The per-route state sweep: settle (animations, fonts, network), then a
title, exactly one primary heading with its designed text, and a
console free of errors. Pair it with the document-level guards
(`guard console=fail page-error=fail csp-violation=fail`) so background
noise fails the run even between checks.

| Input      | Binds                                  |
| ---------- | -------------------------------------- |
| `path`     | the route to sweep, relative to `base` |
| `heading`  | a locator for the primary heading      |
| `expected` | the heading's designed text            |

Class: full (the animation settle; a route without it would run on
light, where `wait-fonts` holds trivially and the run says so).

## typography-from-token — `typography_from_token.kdl`

Computed `font-family` of the root, body, heading and one control, each
compared against one `expected` value the caller binds from the
design-token source the page consumes (`const-from` over the token file
keeps the check computed-versus-token instead of transcribed). The
`matches` comparison op is the escape when engines quote family lists
differently and the token source cannot normalise.

| Input      | Binds                                     |
| ---------- | ----------------------------------------- |
| `expected` | the token's font-family value             |
| `root`     | locator for the root element (`css=html`) |
| `body`     | locator for the body                      |
| `heading`  | locator for a heading representative      |
| `control`  | locator for a representative control      |

Class: full (computed style). S14 dependency: a custom-property read
(`style` over `--*` names or a `token` read) removes the input binding
by reading the token from the page itself.

## viewport-reflow, player-geometry — `viewport_geometry.kdl`

`viewport-reflow` resizes to the bound width and height, reloads the
route, and holds it to no horizontal overflow. Drive it from a `matrix`
over a `width` axis (the `work_tests` package's
`width_matrix_style.kdl` example shows the shape).

| Input    | Binds                         |
| -------- | ----------------------------- |
| `width`  | the viewport width in px      |
| `height` | the viewport height in px     |
| `path`   | the route, relative to `base` |

`player-geometry` reads one media player's box against a height budget
and proves a side-by-side pair stays aligned within 2 px.

| Input        | Binds                                   |
| ------------ | --------------------------------------- |
| `player`     | locator for the player element          |
| `max-height` | the height budget in px                 |
| `lead`       | locator for the pair's leading element  |
| `aside`      | locator for the pair's trailing element |

Class: full (geometry).

## keyboard-focus-journey — `keyboard_focus_journey.kdl`

Two Tab presses must land on the skip link, then the first control, and
the focused control must carry a visible outline. Extend the walk by
repeating the `press` / `expect-focused` pair per stop; each stop is its
own labelled check, so a FAIL names the stop that lost the order.

| Input           | Binds                                |
| --------------- | ------------------------------------ |
| `skip-link`     | locator for the skip link            |
| `first-control` | locator for the first focusable stop |

Class: the walk runs on both; the outline read needs full.

## header-policy, serve-header-echo — `header_policy.kdl`

`header-policy` holds an origin to its availability policy over plain
HTTP reads: the root answers 200 and HEAD is served. Per-step durations
ride the step records, so the first request doubles as a health wake
whose time is recorded. A non-2xx answer is a step error that ends the
run (fail-closed), never a captured status — the `http` capture carries
success responses only, so an absent path or a refused method is
expressed by the error it raises, not by a check (S14: capture over
non-2xx statuses). Class: both (no page is driven).

| Input    | Binds                               |
| -------- | ----------------------------------- |
| `origin` | the origin URL (`http://host:port`) |

`serve-header-echo` proves which request headers reached the origin,
against webprobe's own served origin: its reserved `/_webprobe/echo`
path answers the request line, headers and body back as JSON, so a
document-sent header must appear in the read body. Class: both.

| Input    | Binds                         |
| -------- | ----------------------------- |
| `origin` | the served origin (`${site}`) |

S14 dependency: response-header equality (CSP, HSTS, nosniff, referrer
policy) needs a response-header capture the `http` read does not
expose; the `http` capture carries status, url and body only. Until it
lands, a served origin's CSP is checked by enforcement — `serve` with
`csp=`, `guard csp-violation=fail`, full class — and a live origin's
headers are checked out of band.

## network-leak — `network_leak.kdl`

One URL glob must never be reached across the whole journey: an
aborting route for `forbidden` is installed before the first
navigation, so every request the journey triggers matches against it.
The page plants a marker only the forbidden request would set and a
marker an allowed request sets; the control marker must appear (the
detection works) while the leak marker must never appear (the block
held). Absence alone would be vacuous — the control is what makes it
evidence.

| Input            | Binds                                             |
| ---------------- | ------------------------------------------------- |
| `forbidden`      | URL glob for the host or path (`**/telemetry/**`) |
| `path`           | the journey's first route, relative to `base`     |
| `leak-marker`    | locator for the forbidden request's marker        |
| `control-marker` | locator for the allowed request's marker          |

Class: full. Fetch interception is verified on the rendering build
only — the verified lightpanda accepts `Fetch.enable` but intercepts
nothing, so a route would silently not block. S14 dependency:
`guard external=block` — fail the run when any request leaves the
declared origins — has no executor yet; the route rule is the
expressible shape today.
