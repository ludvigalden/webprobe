# Changelog

## es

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

es 0.4.0 accepts the webprobe 0.7 binary only. A session command can be
cancelled, take request headers, and report its output and failed step.

#### Breaking

- Judge each window's address under `guard external=block`

#### Added

- Give a session `run` its own `headers` and a `reset`
- Session commands name their output capture and report the failing step

#### Fixed

- A cancelled command leaves the JavaScript session open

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

### 0.9.2 (2026-12-25)

Fail probes that passed on unfinished work

A click whose page does not load now fails on firefox and webkit, fill fails
where the field does not hold the value, and cls and stability count a shift
made just before. Probes that passed can now fail.

#### Fixed

- Count a shift made just before cls or stability is read
- Fail a click whose page does not load on firefox and webkit

### 0.9.1 (2026-12-25)

Set the fields firefox and webkit left empty

fill on a range, date, time or colour field on firefox and webkit sets it or
fails; write a date as 2026-03-04, not in the browser's own format.

#### Fixed

- Set range, date and colour fields on firefox and webkit

### 0.9.0 (2026-12-24)

Fail what a step did not actually do

Probes that passed before can now fail: fill and select on fields a person could
not set; url reads on an error page; input to a deaf tab; unwrapped windows
under external=block. The solving key can be named in 1Password.

#### Breaking

- Fill and select only what a person could
- Fail input to a tab an app link left deaf
- Fail an unwrapped window under external=block
- Fail a url read of a page that did not load

#### Added

- Read the solving key from the 1Password item a file names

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

### 0.6.0 (2026-12-13)

Budget shares for single-tenant hosts

- Set the lease budget's shares of a single-tenant host

### 0.5.0 (2026-12-13)

Text waits, history commit, luminance, captures

- back and forward accept wait-until=commit
- navigation captures the URL of a document request, mailto: included
- pixels luminance reads the relative luminance of a shot or colour
- a popup block binds the tab a Ctrl-click opens; click modifiers apply
- A source that leaves a process on its output has not answered
- wait-text waits for an element's text to satisfy a comparison

### 0.4.0 (2026-12-13)

Fetch to file, secrets by reference, more checks

- Check that every regex match in a text satisfies a comparison
- Refuse a bad literal matches pattern at vet; describe it as unanchored
- Bind a default for a let whose reference names an absent key
- A run with no managed browser names the install command
- Take a matrix axis's values from a host file read before the lease
- Quote field names in references and filter or interpolate json-paths
- Children take signals, a step ends what it left, a fetch by origin
- each iterates JSON records and objects, with addressable fields
- eval awaits a promise on full and refuses one by name on light
- expect-no-request checks that no matching request is sent
- Fetch keeps its session on its site, bounds waits, checks body length
- http binds a manual redirect's 3xx and a binary answer's bytes and head
- A step's label takes its references' values when it runs
- A list a path names compares under count-eq and contains-any at run time
- A response read-back binds the browser's headers and JSON body fields
- The latest matching route wins, and route takes method= and body=
- A secret binds only a whole answer, never one the step cut short
- Secrets by reference fail closed on a source's status and answer
- Secret sources take SIGTERM, refuse huge answers, resolve each ref once
- The session reader refuses every field the wire contract types wrongly
- Fetch a response body to a file byte-exact, whole and within a ceiling
- Name a secret by reference: from op, the environment or a command
- Solve challenges and CAPTCHAs by default when a CapSolver key is set

### 0.3.0 (2026-12-09)

Schema v2 (breaking), cookie jars, HTML capture

- Refuse a scalar compare of a record or list read under schema version 2
- Save captures as files with digests, listed in a manifest
- Capture the rendered document, element parts or the source as html
- Accept a capture-only document that declares purpose extract
- Keep an until loop's captures after it; reusing their names is refused
- Accumulate a paginated list across loop iterations with append-to
- Carry a cookie jar between runs with cookies save= and load-cookies
- Stamp saved cookie jars and record them as artifacts
- Declare a context identity and a process proxy with secret credentials
- Bind a param from the environment with --set-env, off the command line
- Apply a declared page identity and an http proxy on the light class
- Read page source, shadow roots and the net meter on the light class
- Emulate a declared time zone on the light class
- Report the browser classes a host can offer, and warm them before a run
- Run on the pinned build relmap serves when relmap is found
- Name the resolved browser's engine and version in the result summary
- Keep the browser's own output as a redacted logs/browser.log
- Report time, CPU and network meters per run and per command
- Give each result a cache_key for hosts that memoize runs
- Say in verdict.retryable whether a failed run is worth retrying
- Add notes to a vet refusal: a near miss, or the members of an enum
- Choose the run tree with --runs-dir and remove one run with runs rm
- Print, write and digest the schema; hello's digest is now sha256:<hex>
- Vet probe documents through the webprobe-vet library, also on WASI
- Let a long-lived host reset, cancel and time-bound session commands
- Report a session's run directory as run_dir in ready
- Keep a session's redacted wire log; a secret it showed fails the command
- Publish the session protocol as a JSON Schema in contracts/
- Number the document schema; within one version it only grows
- Run the light class on lightpanda 1.0.7, up from 1.0.4
- Refuse out-of-range session time bounds instead of defaulting them
- Name the git commit a webprobe build was made from in --version
- Name why a browser install's version probe failed
- Fail goto on an HTTP error page that carries a body, on the full class
- Read an element's html as its inner markup on the light class too
- Scroll a target into view, and a container to its end, on both classes
- Resolve *.localhost names to loopback in the http step
- Apply a declared identity to a worker before its first request
- Report a browser that exits at once as a failed launch
- Wait for chromium's whole DevToolsActivePort file before connecting
- Launch lightpanda with its usage telemetry disabled
- Install browsers behind a TLS-re-signing proxy via SSL_CERT_FILE or _DIR
- Resolve the axe and lighthouse packages through the host proxy and CA
- Redact every line a session writes against its secrets
- Redact a session's saved command documents against every secret
- Stop a session hanging on an event its level keeps off the wire
- Read stdin documents in memory; run.json drops read_copy
- Redact a number equal to a secret in every record a run writes

### 0.2.0 (2026-11-24)

Hostname mapping, TLS fronts, cgroup v1 hosts

- Map exact hostnames to loopback with --map-host
- Front a mapped hostname with run-scoped TLS using --tls-host
- Run on hosts that mount cgroup v1, with kernel limits kept
- Present relmap's version of webprobe in --version
- Serve on IPv4 alone where a host has no IPv6 loopback
- Drop the removed generator task from the protocol file headers

### Older releases

- 0.1.0 (2026-11-15): Baseline of the webprobe command line
