# Recipe catalog

One section per recipe: what it holds a route to, the inputs the
including document binds, and the class it needs. Every input binds
from a `param`; every fragment accepts at `webprobe vet` on its own.

## a11y-state-sweep — `a11y_state_sweep.kdl`

The per-route state sweep: settle (animations, fonts, network), then a
title, exactly one primary heading with its designed text, and a
console free of errors. The browser's own line on a missing file counts:
a page that names no icon has one for `/favicon.ico` on the full class
(`<link rel="icon" href="data:,">` where it is to have none). Pair it with the document-level guards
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

Computed `font-family` of the root, body, heading and one control,
each compared against the page's own design token: the `style` read
answers the token's computed custom-property value off `:root` (`--*`
names are the read's own vocabulary), and every element's computed
font-family must equal it — a hard-coded font or a broken override
fails the check. The read is its own vacuity guard: a token the page
never declares refuses the step instead of comparing nothing. Engines
quote family lists differently; normalise in the token source or use
the `matches` comparison.

| Input     | Binds                                     |
| --------- | ----------------------------------------- |
| `token`   | the custom property name (`--font-body`)  |
| `root`    | locator for the root element (`css=html`) |
| `body`    | locator for the body                      |
| `heading` | locator for a heading representative      |
| `control` | locator for a representative control      |

Class: full (computed style).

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

## header-policy, absent-path, response-headers, serve-header-echo — `header_policy.kdl`

`header-policy` holds an origin to its availability policy over plain
HTTP reads: the root answers 200 and HEAD is served. Per-step
durations ride the step records, so the first request doubles as a
health wake whose time is recorded. Class: both (no page is driven).

| Input    | Binds                               |
| -------- | ----------------------------------- |
| `origin` | the origin URL (`http://host:port`) |

`absent-path` expresses "this path answers this status" without the
error the default posture raises: the `capture` posture holds a
non-2xx answer as a record, and the check compares the status. Class:
both.

| Input    | Binds                               |
| -------- | ----------------------------------- |
| `origin` | the origin URL (`http://host:port`) |
| `path`   | the path under test (`/absent`)     |
| `status` | the status it must answer (`404`)   |

`response-headers` holds the origin to its header policy by equality
over the captured response headers (lower-case names): the CSP must
equal the bound value and HSTS must pin a max-age. Class: both.

| Input    | Binds                               |
| -------- | ----------------------------------- |
| `origin` | the origin URL (`http://host:port`) |
| `csp`    | the exact `Content-Security-Policy` |

`serve-header-echo` proves which request headers reached the origin,
against webprobe's own served origin: its reserved `/_webprobe/echo`
path answers the request line, headers and body back as JSON, so a
document-sent header must appear in the read body. Class: both.

| Input    | Binds                         |
| -------- | ----------------------------- |
| `origin` | the served origin (`${site}`) |

## network-leak — `network_leak.kdl`

A whole journey must never leave the origins the run declared: the
including document's header carries `guard external=block`, and the
run fails (exit 1) the moment any request reaches an origin outside
the run's own — the serve origins, the base, and each navigation
target. The page plants one marker an allowed request sets; the
control marker must appear, so the passing run proves the journey made
requests the guard could observe, and the failing variant (a page
whose request leaves the allowed origins) is the negative control
that exits 1 through the guard itself.

| Input            | Binds                                         |
| ---------------- | --------------------------------------------- |
| `path`           | the journey's first route, relative to `base` |
| `control-marker` | locator for the allowed request's marker      |

Class: both — the guard observes the browser's own network events,
which each class carries; no fetch interception is claimed.

## The bundled battery

The `audit` package's `battery.kdl` composes these recipes into one
runnable document — one lease, one `expect-fields` verdict with a row
per leg. Its legs inline the recipe shapes rather than importing the
fragment files, so the battery stays one self-contained document:
the console-clean read comes from `a11y-state-sweep`, the
availability pair and CSP equality from `header-policy` and
`response-headers` (over the captured response headers), the overflow
sweep from `viewport-reflow` driven by a `matrix`, and the
frozen-capture pair from the `animations=disabled` screenshot option,
beside the `axe` audit the recipes predate.
