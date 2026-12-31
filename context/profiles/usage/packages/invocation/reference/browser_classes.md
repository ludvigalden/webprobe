# Browser classes

| Class   | Engine                                             | Use it for                                                                                                                                                                                                                        |
| ------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `light` | lightpanda: DOM and JavaScript, no layout or paint | navigation, element-targeted interaction, extraction, counting, state waits, cookie, storage, console and response inspection, request routing, downloads, several pages open at once, the document as received (`html source=#true`), open shadow roots (`html shadow=#true`), the `net` meter, a declared page identity, an http proxy and an emulated time zone (`emulate timezone=`) |
| `full`  | webprobe's managed chromium build: rendering       | anything that depends on layout or pixels: computed style, geometry, overflow, screenshots, pixel reads, layout shift, hover and coordinate input                                                                                 |

Light is cheaper to reserve, so it queues faster. Choose it on purpose
for content-only documents; full is the default.

## The class rule

- A document without a `class` header runs on **full**. Omission never
  produces light.
- Light runs only when the document declares `class light`. There is no
  automatic choice and no `auto` value.
- `--class full` on the command line counts as a declaration. It is the
  supported way to run a light document on the full backend. A
  `--class` value that conflicts with the document's own declaration is
  refused.
- The class is fixed for the whole run before the lease is requested,
  and the verdict prints it together with its source (declared,
  default, or command line).

## Why layout reads need full

The light engine does not refuse layout reads: `getComputedStyle`,
element boxes and scroll widths return placeholder values from a
stand-in layout, and its screenshots are not real renders. A geometry
check on light would pass or fail on made-up numbers. So:

- under `class light`, any step that needs layout, paint or real input
  coordinates is a vet refusal (exit 2) that names the step. This
  covers `style` — standard and custom (`--*`) property names alike,
  a custom property's computed value is the full class's own — plus
  `box`, `overflow-x`, `natural`, `hit-test`, `cls`, `stability-arm`
  and `stability` (the jump loop compares real boxes between frames),
  `axe` (the audit reads real contrast, size and visibility) and
  `lighthouse` (the tool drives its own full rendering browser),
  `screenshot` (with or without `animations=disabled`), `pixels`,
  `wait-animations-settled`, `wait … stable`,
  `hover`, `tap`, `wheel`, `mouse-path`, clicks with a button, count or
  modifiers, coordinate scrolling, `emulate text-zoom=` (the injected
  stylesheet channel the zoom rides does not exist on the light
  engine), and `emulate color-scheme=`,
  `reduced-motion=` or `media=` (light accepts these settings without
  applying them), `emulate locale=` and `javascript=` (light accepts
  the locale without applying it and refuses disabling script; its
  `timezone=` is applied), and `in-frame` (the light engine exposes no `contentDocument`, so no
  frame-scoped locator can resolve under it; frame scoping is full-only
  and the refusal names the step:
  `in-frame-unsupported-under-light`), and `popup` (the light engine
  announces no target for a page its opener creates, so no popup can be
  bound; popups are full-only and the refusal names the step:
  `popups-unsupported-under-light`), `service-workers allow` and
  `service-workers block` (the light engine has no service workers:
  `navigator.serviceWorker` is absent, so there is nothing to allow or
  block), and `guard csp-violation=fail` (the light engine reports no
  CSP violations; the default `warn` runs and is printed in the verdict
  as a limit that could not be observed). The service-worker options and the failing CSP guard refuse as
  `full-only-under-light`;
- `init-script` runs arbitrary page script whose effects webprobe
  cannot see, and is refused under `class light`. `eval` runs under
  light inside the layout-API tripwire described below, so a layout
  read inside it refuses the step;
- `client-cert`, `extension`, `force-extension` and
  `persistent-profile` are refused under light, because the light
  engine supports none of them;
- pages in one light context live beside one another as on full:
  several named pages can be open at once, sharing the context's jar,
  and events route to the page that caused them. An anonymous `page`
  closes at its block's end; a named page stays live until
  `close-page <name>`;
- a popup no block wraps cannot be seen on light, so it can be neither
  closed nor reported: every light run declares the
  `popups-unobservable-on-light` limitation;
- a `<meta http-equiv="refresh">` with a delay and a `Refresh` header are
  not followed on light. One without a delay is followed after the `goto`
  has ended, which answers with the page that redirects: `wait` for what
  the next one shows before you read. A click answered 204, 205 or a file
  leaves the page on light, where full stays on it: the next read fails
  `navigation-failed` until a `goto`, also after a `download` block. An
  answer light renders nothing of (`+json`, no `Content-Type`) fails a
  `goto`, or the read after a click, the same way. A
  link with a named `target` opens in the page itself. A disabled `<select>` no option of which is marked `selected` reads
  as the empty string, where chromium answers its first option;
- downloads run on light with a declared limitation: the light engine
  delivers byte-exact files but emits no download events, so webprobe
  waits for the landed file to stand still and its transfer to end (one
  that breaks off is `download-failed`), and when the
  server sends a `Content-Disposition` filename it wins over the
  link's `download` attribute (full lets the attribute win); with no
  Content-Disposition the attribute names the file on both classes.
- light loads no frame and runs no worker, so nothing they would show, ask
  for or raise is there to be checked. It asks for linked stylesheets, so
  that what they hide is not shown, but for no image or font, and sends no
  beacon, so neither `guard external=block` nor
  `expect-no-request` can hear one there: look for a tracking pixel on
  full. It opens a WebSocket and tells of none: neither hears it, and a
  `route` lets it by;
- light tells of no error a custom element raises in its
  `connectedCallback`, so `guard page-error=fail` does not hear it;
- `back` onto the answer to a sent form asks its address again with GET
  on light, where full fails the step or shows the answer it kept: check
  such a journey on full;
- light's `Tab` cannot pass a hidden element (the `press` fails
  `action-no-effect`), gives a `<summary>` no focus and may walk a closed
  `popover`: check keyboard order on full;
- light moves no focus when a dialog opens or for `autofocus`, so
  `expect-focused`, `text "focused"` and `press "Tab"` after either can
  answer wrongly: check focus order on full;
- light rejects `import()` called from an inline handler attribute, and
  a click on a `download` link outside a `download` block asks for
  nothing there, so `expect-no-request` cannot hear it: check either on
  full;
- light's stylesheets are the linked ones alone: it requests no
  `@import`, ignores `adoptedStyleSheets` and applies a sheet marked
  `disabled`, so what such a sheet alone hides or shows is judged wrongly:
  check a page styled that way on full;
- a page whose script never ends can cost light some twenty seconds
  beyond `run-ms` before the run ends `infra`;
- light can tell of an error the page itself catches: a `response.json()`
  that is no JSON raises `page-error: SyntaxError: failed to parse` though a
  `catch` handles it, and the `catch` of `new Response(text).json()` never
  runs. Judge such a page on full, or turn the guard off;
- a script that names an element by its bare `id` can work on light and
  not in a browser people use, where the window's own property of that name
  wins (`status`, `name`, `top`): check a page people use on full;
- a dialog holds its page still until someone answers it, so light and
  chromium answer each at once: an `alert` and the question before leaving
  a page are accepted, a `confirm` and a `prompt` cancelled. A page that
  must hear yes gets it from an `init-script` that replaces `confirm`
  (full only), or after the `goto` from
  `eval "window.confirm = () => true; 1" reason="answer yes"` (the `1`
  because a function is no value to answer with);
- webprobe's own reads and actions run beside the page's JavaScript, on
  light and chromium: they share its document and none of its globals, so
  a page that replaces `JSON.stringify`, `getComputedStyle` or
  `querySelector` decides nothing they answer. Three things stay the
  page's to say: what an `eval` or an `init-script` gets, a custom
  element's own `value`, `checked` and `disabled`, and what the document
  itself shows. A property a page's script sets on an element that is no
  custom one, `value` on a `div` say, is not read: use `eval` for it. An `axe`
  audit runs there too, by axe-core's own reading: a form whose controls
  are named after DOM properties (`getAttribute`) can still end it. On firefox and webkit every read runs in the page's own
  JavaScript, so there a page can decide the answer;
- a page whose script never ends ends the step it holds: on full as
  `step-timeout` (exit 3), since the browser still answers for itself; on
  light the whole engine is held, which is the browser's failure (exit
  4);
- `html source=#true` reads the main document as received on light
  as on full, for a document the light engine decoded as UTF-8. The
  light engine answers a document of any other encoding with its raw
  bytes where full transcodes them to UTF-8, so on light a response
  that declares another charset, a body that is not UTF-8 text, or a
  `<meta charset>` naming another encoding fails the step
  `source-unavailable` instead of answering bytes full would not give.
  A UTF-8 byte order mark that opens the document is dropped on both
  classes, as full decodes it.

What light does run: clicks, fills, checks and focus are dispatched to
the DOM element, not to screen coordinates, so one behind an open modal
dialog or in an `inert` part takes a fill, a check or focus and a locator
still finds it, where full does neither (a `click` fails there on both
classes, as `action-no-effect`; light knows no cover); lightpanda reports
no `console.assert`, so webprobe has a failed one written as
`console.error`; keys go to the focused
element, but type nothing into a field of a shadow root or one that takes
a date or a color (`action-no-effect`; `fill` sets it), and more than
`maxlength` lets a person type; in a `contenteditable` a `press`ed text
goes to the front of what is there and `End` and the arrows move nothing
(`fill` replaces it, as on full), and an `e`
in a number field drops what was typed before it: use full for both; `wait … visible` and `wait … hidden` are judged from the
element's connection and its `display`/`visibility` cascade, the same
rule on both classes; `text` is whitespace-normalised `textContent` on
both classes, which holds nothing of a shadow root and nothing a page
puts in a slot of one: read a slotted title by its own locator, not
through the dialog that shows it.

## Resolution

Each class resolves exactly one binary before the lease is requested;
the `PATH` is never consulted for a browser (only for relmap). The
order, for each class: an override; else, when relmap is found, the
pinned build relmap serves (`cli_invocation.md`, "Served builds"); else
the managed install.

- **full**: the `--browser-path` flag (or `WEBPROBE_BROWSER_PATH`) when
  given, else the pinned Chrome for Testing build relmap serves, else
  the managed install's `current` chromium build, re-hashed
  against the recorded hash at resolution. An override that resolves —
  after following symlinks — into a browser cache shared with other
  tools is refused (`browser-path-shared-cache`); a relative, missing
  or non-executable override is refused (`browser-path-missing`).
- **light**: the `--light-binary` flag (or `WEBPROBE_LIGHT_BINARY`)
  when given, else the pinned lightpanda build relmap serves, else the
  managed `current` lightpanda build, else the run fails with
  `lightpanda-missing`, unless `WEBPROBE_INSTALL_ON_FIRST_USE` names
  `lightpanda` (see Managed installs). Whichever build runs, it is launched with
  `LIGHTPANDA_DISABLE_TELEMETRY=true`, so it sends the vendor no usage
  report: the only requests a light run makes are the document's.

A relmap that is found and cannot serve the build stops the run with
`browser-served-refused`; it is never replaced by the managed install.
The headless-shell variant and the engines below resolve the same way,
each its own kind's pinned build.

### The headless-shell variant

`browsers install --variant headless-shell` installs the Chrome for
Testing headless shell beside the full build, under its own
`headless-shell/` directory, as a second pinned manifest entry per
platform. A run selects it only explicitly — `run --variant
headless-shell`, or `WEBPROBE_VARIANT=headless-shell` — never
automatically: a default install or run always means the full build,
and `--variant headless-shell` never combines with `--browser-path` or
with a light document. The shell renders and captures like the full
build, but it loads no extensions and runs no persistent profiles or
client-certificate policy: a document naming `extension`,
`force-extension`, `client-cert` or `persistent-profile` is refused
by name
(`binary-lacks-extensions`, `binary-lacks-client-cert`,
`binary-lacks-persistent-profile`) before any lease — a refusal, never
a downgrade to another build.

An invalid override, and a relmap's refusal, are never silently
replaced by the managed install: each is a refusal. The install root can be moved with
`WEBPROBE_BROWSERS_HOME` (see `cli_invocation.md`).

### The engine axis

Beside the class, `--engine chromium|firefox|webkit` selects which
full-class renderer a document runs; `chromium` is the default, exactly
as `--variant` selects which chromium build. The engine is orthogonal
to the class: firefox and webkit are rendering engines (class `full`),
and the light engine is lightpanda alone, so a document that runs on
`class light` refuses any other engine spelling (`engine-under-light`)
and `--engine` never combines with `--browser-path` or `--variant`.
The document's own `class` header stays class-only — an engine is
selected on the command line (`--engine` or `WEBPROBE_ENGINE`), never
declared in the document.
Hostname mapping (`--map-host`, see `cli_invocation.md`) and the TLS
endpoint in front of a mapped hostname (`--tls-host`) are chromium's
alone: both are refused beside `--engine firefox` or `--engine webkit`,
and under `class light`. The document's `identity` and `proxy` options
(`document_anatomy.md`) are declared for chromium and for light, and
firefox and webkit refuse a document that writes one with
`engine-lacks-capability`. On chromium an identity is applied to pages
and to every worker of the context, with the exceptions
`document_anatomy.md` names. On light it is applied to
pages, and read back from each page's navigator after it is set, since
lightpanda answers an override it ignores as if it had applied it: a
user agent naming Mozilla is refused at vet
(`identity-impersonation-under-light`), and any other mismatch fails
the run (exit 4) before the page's first document. Light announces no
worker target and runs no worker script, so there is no worker for an
identity to miss. The light proxy is lightpanda's `--http-proxy`: an
`http://` proxy only (an `https://` one is refused `proxy-invalid`),
its bypass passed to libcurl as `NO_PROXY`, see `document_anatomy.md`.

`browsers install --engine firefox` and `browsers install --engine
webkit` install the pinned playwright CDN builds beside chromium under
their own `firefox/` and `webkit/` directories, checksum-pinned like
every manifest entry. Each engine carries its own capability
declaration, recorded from driver facts — never probed, never assumed —
and until an engine's facts are recorded, every capability it has not
declared is a vet refusal naming the engine and the capability
(`engine-lacks-capability`): an engine document fails closed rather
than running on unverified capabilities. Neither engine declares
`popups`, so a `popup` block under `--engine firefox` or `--engine
webkit` is refused the same way. The engine's install answers
`browsers list` and `browsers prune --kind firefox|webkit` like any
other install, and `webprobe doctor` checks it the same way.
The webkit build is not self-contained: its MiniBrowser loads system
libraries (libevent among them) that a minimal Linux host may lack.
The install's version probe then fails `browser-install-unverifiable`,
quoting the loader's line that names the missing library, and nothing
is made current; install the host's packages for it and retry.

## Which classes a host can offer

`webprobe capabilities --format json` reports, per class, the engine,
version, variant and source the resolution above would give, and
whether it is available now (an override, a served build or a managed
install) or only installable. `webprobe warm` makes the pinned build
ready ahead of a run. What a host must know before it advertises
`browser class=light` or `class=full` (Linux, cgroup delegation,
glibc) is in [Footprint for hosts](distribution.md#footprint-for-hosts).

## No substitution

If the host cannot provide the resolved class, the run fails with an
infrastructure exit (4) that names the missing backend — for example
`browser-install-missing` when no managed full-class build is installed
and no override is configured. webprobe never downgrades full to
light, never upgrades light to full, and never falls back silently. It
never attaches to a running browser instead either: that is
[`--attach`](cli_invocation.md#working-in-a-running-browser), asked for
by name.

A `client-cert` on `class full` realizes a per-run browser policy as
root: the browser enters a private mount namespace and reads the
per-run policy over the install's recorded path, so nothing under
`/etc` is written and no mount outlives the browser. A caller that is
not root is refused with `policy-write-refused`, which names the
kernel switch that stands in the way; there is never a fallback to a
run without the certificate. The same mechanism force-installs an
extension: `force-extension <id> update-url=<url>` writes the
`ExtensionInstallForcelist` policy, and the browser installs the
extension from the update url — a forced extension's content scripts
run only in the browser's own default context, so the run must also
name a `persistent-profile`. The same holds for an unpacked
`extension`: without a `persistent-profile` the run is refused at vet
(`extension-profile-missing`), because the context webprobe creates
would never see its content scripts. `webprobe doctor` reports the host inputs
of the realization as a `limited` line rather than a failure.

`eval` runs under `class light` inside a layout-API tripwire: the
answer is JSON like any other, and a layout read inside the script
refuses the step (`tripwire-layout-read`) instead of answering numbers
no layout engine produced. The tripwire stands only while the script
runs synchronously, so a script that answers a promise is refused on
light (`eval-failed`); on `class full`, `eval` awaits the promise
within its bound and binds what it resolves to, which a frame-aligned
read (`requestAnimationFrame`) needs. `init-script` stays refused under `class
light` (`opaque-under-light`).
