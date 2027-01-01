# Changelog

## es

### 0.7.0 (2026-12-27)

Accept the webprobe 0.10 binary

es 0.7.0 accepts the webprobe 0.10 binary only. A probe or session run through
it on 0.10 is refused where it holds an empty block on a step that takes none,
or an unquoted value that `//` cuts after a `:`.

#### Breaking

- Accept the webprobe 0.10 binary

### 0.6.0 (2026-12-24)

Accept the webprobe 0.9 binary

The es packages accept the webprobe 0.9 binary only; a 0.8 binary is no longer
accepted.

#### Breaking

- Accept the webprobe 0.9 binary

### 0.5.0 (2026-12-24)

Accept the webprobe 0.8 binary

es 0.5.0 accepts the webprobe 0.8 binary only. Probes run through it on 0.8 can
fail where they passed on 0.7.

#### Breaking

- Accept the webprobe 0.8 binary

### 0.4.0 (2026-12-24)

Accept the 0.7 binary; cancel a command

- Judge each window's address under `guard external=block`
- A cancelled command leaves the JavaScript session open
- Give a session `run` its own `headers` and a `reset`
- Session commands name their output capture and report the failing step

### 0.3.1 (2026-12-12)

Accept the 0.3 binary and install from git

- The es packages accept the 0.3 binary and install from git by path

### 0.3.0 (2026-12-09)

Notes on vet refusals

- Carry a vet refusal's notes, such as a near miss, in refusal.notes

### 0.2.0 (2026-11-24)

Hostname mapping and TLS fronts in run

- Map exact hostnames to loopback with the mapHost option
- Front a mapped hostname with run-scoped TLS using tlsHost

### 0.1.0 (2026-11-15)

Baseline of the TypeScript packages

## webprobe

### 0.10.1 (2027-01-01)

Guards hold workers; pages that move on pass

A `route` that aborts or fulfils and matches a WebSocket now fails, and a very
large upload may never go out while requests are held. Guards reach workers,
clicks land in turned frames, and pages that close or move on keep the run
going.

#### Documents that passed before may now fail

- On chromium, a WebSocket, a WebTransport or a page loaded ahead that the
  latest matching `route` was to `abort` or `fulfill` fails the run as
  `guard/route` (exit 1). Keep it from its host with `allow-hosts`, or let it
  through with a later `route "<its address>" continue`.
- `route`, `guard external=block` and `expect-no-request` now reach shared and
  service workers, and what a page asks for as it is left or closed (a beacon, a
  `keepalive` fetch). A probe that passed though such a request was made now
  fails, and one a `route` matches is answered or aborted.
- A very large upload (tens of MB) may never be sent under `route`,
  `external=block` or `expect-no-request`, as already under `allow-hosts`. Test
  such an upload without them.
- A click, tap or check in a frame that is hidden, inert, clipped away or takes
  no pointer is refused, and in a frame drawn in perspective can end
  `action-no-effect`.
- A session `run` segment whose braces do not balance is refused, and so is a
  `set` or `serve` name that no document could bind, such as `user_name`.

#### Fixed and changed

- A `click`, `press` or `tap` at which a page closes itself passes. One that
  closes before the last of several ends the step `page-gone`.
- `emulate text-zoom` follows the page to a document it goes to by itself, so
  sizes read and pictures taken there are the zoomed ones.
- A `screenshot` taken as the page goes to another document shows the one it
  goes to.
- A second `screenshot animations=disabled`, or `emulate text-zoom`, no longer
  ends the run after a click or a script has opened another document.
- A click, a tap, a checked box and the picture of an element land right in a
  turned, mirrored or skewed frame.
- `identity` reaches workers, and chromium no longer sends the network error
  reports a site asks for.
- A session tells refusals and `step` events by the segment's own lines and
  columns. A host that subtracted the wrapper's lines must stop doing so.

#### Known limits

- Still not held or heard: a WebSocket opened as its page is left, reports of
  the Reporting API, WebRTC, and workers in an attached browser.
- A frame of another origin below the window is still blank in a picture of the
  page, which now says so.
- A click still lands in the wrong place in a frame turned by a closed shadow
  root, under two large 3D turns, or in webkit in a turned SVG group.
- A page that never stops going on fails a `screenshot` step `page-gone`, or now
  and then `step-timeout`.

### 0.10.0 (2026-12-27)

Schema 3; fill and in-frame act in more places

Schema version 3 refuses two things version 2 accepted (see Breaking and
`schema-compat/notes/3.md`). Steps that were refused now act: `fill` in an
editable element, and `in-frame` into a frame of another origin on chromium,
with its guards.

#### Breaking

- Refused now: a children block that holds no node, on a node that takes none,
  such as `goto "…" {}` or a block with every step commented out. Remove it, or
  drop it whole with `/-{ … }`.
- Refused now: an unquoted value ending in `:` that `//` cuts short, such as
  `goto http://host` (`value-cut-by-comment`). Quote it.
- Both hold for `vet`, `run` and `session`, in documents and in provider
  manifests. How to migrate: `schema-compat/notes/3.md`.

#### Added

- `fill` writes in an editable element (`contenteditable`, `plaintext-only`,
  design mode) on light, chromium, firefox and webkit, and fails
  `action-no-effect` where the text is not there afterwards.
- `in-frame` enters a frame of another origin, such as a payment form or a
  sign-in box, on chromium, and the guards of the page hold there too. Firefox
  and webkit refuse such a frame and say so; light refuses `in-frame` as before.
- A probe that was refused at such a step now goes on, and clicks and types
  there.

#### Security

- A secret is redacted however an editor respells it: another letter case,
  curved quotes, long dashes, characters that are not seen, or spread over
  elements.

#### Known limits

- A shared worker's requests, and keepalive requests sent as a page is left, go
  past `route`, `external=block` and `expect-no-request`, and a WebSocket goes
  past a `route` abort; `allow-hosts` holds for all of them (#187).
- In frames, a click in a rotated or mirrored frame lands in the wrong place, a
  frame no one can use still takes clicks, a full-page screenshot shows a
  cross-origin frame outside the window as blank, and a click note is missing
  where the frame is removed on hover (#188).
- In a `session`, a refusal on a line that starts with `allow-hosts` reports a
  wrong column (#191).

#### Older versions

- webprobe before 0.9.4 could print secrets in logs, and 0.9.4 parts of them.
  Update, and look through kept logs.

### 0.9.5 (2026-12-25)

Mask engine-named secret parts, named keys

Parts of secrets named by engine errors are masked. On firefox and webkit,
`press` takes `Space`, `Home`, `End`, `PageUp` and `PageDown`, and a page script
that throws fails its step.

#### Fixed

- Mask what an engine names of a secret; named keys

### 0.9.4 (2026-12-25)

Mask secrets that were printed, type signs

- Mask secrets that were printed, and type signs

### 0.9.3 (2026-12-25)

Fail eight older ways a probe passed wrongly

- Fail or fix eight older ways a probe passed wrongly

### 0.9.2 (2026-12-25)

Fail probes that passed on unfinished work

- Count a shift made just before cls or stability is read
- Fail a click whose page does not load on firefox and webkit

### 0.9.1 (2026-12-25)

Set the fields firefox and webkit left empty

- Set range, date and colour fields on firefox and webkit

### 0.9.0 (2026-12-24)

Fail what a step did not actually do

- Fill and select only what a person could
- Fail input to a tab an app link left deaf
- Read the solving key from the 1Password item a file names
- Fail an unwrapped window under external=block
- Fail a url read of a page that did not load

### 0.8.0 (2026-12-24)

Click only what a person could click

- Refuse to read a password value in an attached browser
- Hold the steps of a block to its timeout
- Fail a click that a person could not make
- Count a failed console.assert as a console error

### 0.7.0 (2026-12-24)

Probes can now fail where they passed

- Fail an action or read on a page that cannot be loaded
- Read an empty ledger root in `doctor`, and correct the docs
- Judge each window's address under `guard external=block`
- Redirect `http` as `fetch` does, and ask a field before filling it
- Fail light's reads after no page, and name table cells by text
- Refuse at vet a locator, a name or a check that cannot mean what it says
- Know a secret in more forms, and keep short fields of one hidden
- `serve` never picks a port the browsers refuse to open
- Say why a step came to nothing, and fail one that did nothing
- A click that opens a page ends once that page is there
- An action on an element outside the window fails as `hit-test-empty`
- Pointer and key actions reach the element they name
- An action meets the element it names, or says what kept it from it
- End a `check` or `fill` that changed nothing as `action-no-effect`
- The agent summary has one `code`, the exit's number
- An attached run's page does not open the browser's debugging port
- Work in a running Chromium with `--attach 127.0.0.1:PORT`
- An attached browser's downloads reach the run, its cookies do not
- What a context is given reaches its pages open beside
- A step no longer waits for the reader's next turn
- A cancel no longer waits for a slow server or a hung page
- A cancelled `goto` no longer lands under the next command
- A click that lands on another element than its target says so
- Keep the finished steps of a run that is cut short
- Page dialogs no longer hang a run on the full class
- `webprobe diff` finds two runs that kept the same files equal
- `diff` two runs that repeat a step path unequally often
- `webprobe diff` reports a screenshot or download whose bytes changed
- A `download` follows files from tabs, frames and scripts
- Files of one name that arrive together are each kept
- Firefox and webkit fail on the pages the classes fail on
- A failed check records what it saw and what it wanted
- An `upload` or `download` keeps a file name that is not ASCII
- A download on its way has all the time it takes
- Runs a restart or a kill left behind can be cleaned up
- A failed `expect-focused` names what has the focus
- A frame of another site is set up as its page is
- Frames that change site under an `identity` never close the page
- A `goto` or `reload` waits for its own page to load
- Guards hear a page's frames of other sites and its workers
- A guard judges what the last step of a page raised
- A HAR holds the headers sent and got, without what signs in
- Settle `back` and `forward`, and fail a history step that loaded nothing
- `reload`, `back` and `forward` fail on an error page, as `goto` does
- End a navigation `allow-hosts` refuses as `host-refused`, final
- `expect-fields` judges a whole `http` answer
- `wait-network-idle` settles beside a worker or a foreign frame
- `cookies` after its context's page closed reads the whole jar
- `label=` finds date, colour and file inputs and wrapped selects
- A session fails on a forbidden request made between commands
- An error raised by a page the run has left is heard
- A failed block no longer changes how later steps are judged
- A light download waits for its transfer to end
- A `goto` on the light class asks for its page once
- `goto` on light fails on a file or a 304, as on full
- `back` and `forward` follow a redirect on the light class
- `goto "about:blank"` works on the light class
- `vet` refuses a list field's argument that its kind does not read
- A check never passes over list items it cannot compare
- A `list` without a `field` says that it only counts
- Keep a matrix run whose axis value holds `=` or repeats
- A browser killed for its memory is always named as such
- Messages say where a run stopped and what to do next
- A named page is come back to as it was left
- `wait-network-idle` no longer passes on a page that keeps asking
- `expect-no-request` hears frames, workers, sockets and tabs
- Report an operand a check cannot compare as `operand-invalid`
- `vet` refuses a check that compares a locator's own text
- A page's text no longer passes for a line of the output
- What the page throws as it is read ends as `eval-failed`
- Patterns no address can match are refused; routes hold past workers
- `pixels at=` takes the fractions of a pixel a `box` gives
- A read that a navigation interrupts is asked of the next page
- A page can no longer forge what webprobe reads from it
- A `select` and a light session's `context` say which form works
- A step says when the page asked a question that was answered no
- A reset connection is no page, and a hung page is a failed step
- Run the verb that follows `--runs-dir`
- Two contexts of one run no longer share a page of the same name
- A `screenshot` of an element without an area is a failed step
- `scroll to=bottom` moves the page, and no step acts on a moving one
- A secret is withheld however its characters are escaped
- A step's own timing is no longer taken for a secret
- A secret is redacted as a form, HTML or JSON spells it
- `secret=#true` hides a read that binds no name
- A session loses no command after an empty line
- Give a session `run` its own `headers` and a `reset`
- A session's summary lists what limits its evidence
- `expect-no-request` hears a tab that is sent on or stays empty
- Compare whole numbers of any length exactly
- Add allow-hosts to guard the hosts a page reaches, and the path filter
- Stop an ended run's CPU reading from holding the queue shut
- A run can install a missing lightpanda on first use when asked
- A run-time pattern that does not compile is now pattern-invalid
- Session commands name their output capture and report the failing step
- The page kind and the embedded widget kinds carry neutral names
- Breaking: --declared-automation replaces the flag's earlier name
- Tools webprobe starts before a grant begin with the default mask

### Older releases

- 0.6.0 (2026-12-13): Budget shares for single-tenant hosts
- 0.5.0 (2026-12-13): Text waits, history commit, luminance, captures
- 0.4.0 (2026-12-13): Fetch to file, secrets by reference, more checks
- 0.3.0 (2026-12-09): Schema v2 (breaking), cookie jars, HTML capture
- 0.2.0 (2026-11-24): Hostname mapping, TLS fronts, cgroup v1 hosts
- 0.1.0 (2026-11-15): Baseline of the webprobe command line
