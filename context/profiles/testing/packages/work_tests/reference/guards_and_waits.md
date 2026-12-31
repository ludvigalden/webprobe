# Guards and waits

Two kinds of steps keep a test honest without being checks
themselves: **guards**, which watch the whole run in the background,
and **waits**, which hold a step back until the page is ready.

## Guards

A `guard` header sets background tripwires for the run:

```kdl
guard console=fail page-error=fail csp-violation=warn external=block
```

| Tripwire        | Values                     | Default  | Fires on                                   |
| --------------- | -------------------------- | -------- | ------------------------------------------ |
| `console`       | `fail`, `warn`, `off`      | `fail`   | a console error from the page              |
| `page-error`    | `fail`, `warn`, `off`      | `fail`   | an uncaught page exception                 |
| `csp-violation` | `fail`, `warn`, `off`      | `warn`   | a Content-Security-Policy violation report |
| `external`      | `block`, `record`, `allow` | `record` | a request leaving the site under test      |

- A fired `fail` guard is a FAIL (exit 1); a fired `warn` guard is a
  `warn` line.
- A guard is not a check. A run whose only "check" is a silent guard
  is vacuous: a page with no script also has no console errors. Every
  document still needs at least one `expect`-family check.
- A guard watches while the run lasts, and the run ends with its last
  step. An error the page raises later, from a timer or a late
  response, is not seen: wait for what the page does last before the
  final check. That holds for an error raised just as a step leaves the
  page too: whether the browser still tells of it is chance.
- `external=block` fails the run (exit 1) the moment a request leaves
  the origins the run holds internal — every `serve` origin, the
  `base`, and each URL the run itself navigates to, with what the server
  redirects that `goto` to. What any other request is redirected to (a
  link's, a script's `fetch`) counts as a request too. So does the address of
  a window the page opens on full, in a `popup` block or not, where it
  is one on a server (`about:blank` asks no one). Everything else is
  external: the guard observes the browser's own network events (both
  classes carry them), so a leak is a failure, never infrastructure.
  A WebSocket belongs to the origin of the same host and port over
  HTTP; the light engine tells of none, so check sockets on full. On
  chromium a shared or a service worker is heard, and what a page asks for
  as it is left or closed; not surely what a frame of another site asks for as
  it goes, a WebSocket opened at the moment its page is left or
  `<link rel=prerender>`, nor, in an attached browser, a shared or a service worker. In a browser of the
  run's own, `allow-hosts` keeps every one of them from another host. A
  `data:` address asks no one, and a `blob:` one is its page's own.
  `record` runs with the gap declared as a limit, and `allow` lets
  requests through silently.
- CSP violations cannot be observed on the light class: under
  `class light`, `csp-violation=fail` is refused at vet, and the
  default `warn` is printed in the verdict as an unobservable limit.
- A popup no `popup` block wraps is closed as soon as it is seen and
  recorded as a `guard/popup` warning; the run is judged on its own
  checks. Under `external=block` it is a failure: what it asks for is
  not heard, a blank window the page writes into included, so wrap it in
  a `popup` block. On its own, `allow-hosts` keeps such a window from
  another host (not WebRTC's UDP, nor beside a declared `proxy`), but the
  run does not fail for it, and a window with an address of its own gets
  no `guard/allow-hosts` line; what a blank window the page writes into
  asks for is usually counted in that warning. Light cannot see popups at
  all, so a light run declares `popups-unobservable-on-light` instead.
- Shared guard settings belong in a consumer fragment or a document
  template, not in each journey by hand.

## Waits

Wait on a condition, never on the clock:

| Step                                | Holds until                                                                                                             |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `wait <locator> <state>`            | the element is `visible`, `hidden`, `attached`, `detached`, `enabled`, `disabled`, `focused`, `not-focused` or `stable`; an empty element counts as visible, so wait for a message with `wait-text … ne ""`; where nothing matches, only `hidden` and `detached` hold; `enabled` and `disabled` are the browser's own: read `aria-disabled` with `attr` |
| `wait-load`                         | a page load state is reached                                                                                            |
| `wait-text <locator> <op> <expected>` | the element's text satisfies the comparison; an element not there yet is waited for |
| `wait-url <op> <expected>`          | the URL satisfies the comparison                                                                                        |
| `wait-network-idle quiet-ms=`       | no request has been in flight for the quiet window                                                                      |
| `wait-animations-settled [within=]` | running animations have finished                                                                                        |
| `wait-fonts`                        | web fonts have loaded; one the browser asked for and could not load ends the step, named                              |
| `retry-until every-ms= max= { … }`  | the reads inside satisfy the `until` comparison, at most `max` times                                                    |

`goto`, `reload`, `back` and `forward` take `wait-until=load` (the
default), `domcontentloaded` (the document is read whole, its images may
not be) or `commit` (the browser stands on the new document, of which
nothing may be there yet). After either, wait for what the next step
needs before reading the page.

Every wait is bounded by the step timeout; a wait that times out is an
execution error (exit 3), never a pass. A `repeat … until` or
`retry-until` whose condition never holds inside its bound exhausts
the bound: also an execution error, named `bound-exhausted`.

The reads of the poll or pass whose `until` held are bound after the
loop, so check the value that satisfied it without reading again (a
page can change in between); a `repeat` index stays inside the loop:

```kdl
retry-until every-ms=250 max=40 {
    text "css=article h1~1" as=h2
    until "${h2}" eq "Thinking in React"
}
expect "${h2}" eq "Thinking in React"
```

`wait-url` holds the moment the URL first satisfies the comparison, so
a loose comparison can hold on the page you are leaving. During
client-side routing, `wait-url contains "/login"` holds on
`/login?next=/account` before the sign-in redirect has happened, and
the steps after it read the wrong page. Wait for the destination with
`eq` and the full URL — `wait-url eq "https://shop.example/account"` — or with a
comparison only the destination can satisfy, such as `ends-with`.

`wait-text <locator> <op> <expected>` holds the moment the element's
text (normalised as the `text` read does) first satisfies the
comparison, which is how to wait for what an `aria-live` region
announces without a `retry-until` poll. A locator that matches nothing
yet is waited for, not an error; a locator that matches several
elements is, as for `text`. The same caution as `wait-url` applies:
a loose comparison can hold on the old text, so wait for the value the
announcement ends with. It runs on both classes, and the list modes
(`count-eq`, `contains-any`, `in`) are refused at vet as
`list-compare-mode`.

Inside `retry-until`, a read whose target is not there yet (a locator
matching nothing, or an element without the attribute, value or field
read) ends that poll as "not yet", and the next poll reads again. So a
poll can wait for an attribute that a script sets later. If no poll
ever finds the target, the bound exhausts, and the `bound-exhausted`
message names the miss that ended the last poll.

`retry-until` polls reads only: an action inside it (`click`, `fill`,
`press`, `goto`) is refused at vet. To retry an action until the page
answers it, write a `repeat` with an `until` child. Each pass runs the
whole body, and the loop stops after the first pass whose `until`
holds:

```kdl
repeat 5 {
    click "role=button[name=\"Submit\"]"
    wait-text "role=status" ne "" timeout-ms=10000
    text "role=status" as=status
    until "${status}" contains "Saved"
}
```

An empty element counts as visible, so what the pass waits for is the
element's text. Bound every pass with a condition wait rather than a duration wait,
so a slow answer is waited for and a missing one exhausts the count as
`bound-exhausted` rather than passing. Unlike `retry-until`, a read in
a `repeat` body that misses its target is an execution error, not a
"not yet", so wait for the element before reading it.

### The one duration wait

```kdl
wait-cap 1500 reason="hover-intent delay is 1200 ms in the design system"
// …
hover "role=menuitem[name=\"Products\"]"
wait-at-least 1200 reason="hover intent delay"
```

- `wait-at-least <ms> reason="…"` is the only fixed delay, for when
  the delay _is_ the behaviour under test (a hover-intent timer, a
  debounce). The reason is required.
- It is capped at 1000 ms. A document can raise the cap once, in its
  header, with `wait-cap <ms> reason="…"`, to at most 5000 ms. Anything
  longer is a condition wait in disguise.
- Each executed duration wait is a declared **elision**: it is listed
  on its step and counted in the summary (`duration waits: N`).
- `forbid duration-waits` in the header turns any `wait-at-least` into
  a vet refusal, for suites that must have none.

## Elision discipline

Four things a run did not fully check are declared, never hidden:
duration waits, `optional` misses, skipped matrix cells, and `eval` or
`init-script` uses. They are listed per step and counted in the
summary line; they never change the exit code by themselves. Read the
elision line before trusting a pass, and keep it short:

- prefer a condition wait to `wait-at-least`;
- use `optional=#true` only for elements that are genuinely sometimes
  absent (a consent banner), never to silence a flaky locator;
- reach for `eval` only when no step expresses the read, and give it a
  reason;
- use `forbid eval|duration-waits|optional` to make a suite refuse
  the elisions it must never contain.

The exit codes and the full elision rules are in the usage profile's
`exit_codes.md`.
