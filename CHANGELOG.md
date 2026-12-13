# Changelog

## es

### 0.3.1 (2026-12-12)

Accept the 0.3 binary and install from git

es 0.3.1 accepts the webprobe 0.3 binary released beside it, which es 0.3.0
refused, and webprobe-vitest now installs from a git tag with core as its peer.

#### Fixed

- The es packages accept the 0.3 binary and install from git by path

### 0.3.0 (2026-12-09)

Notes on vet refusals

A vet refusal from webprobe-core now carries notes in refusal.notes: a near miss
for a misspelt name, or the members of the enum it expected.

#### Added

- Carry a vet refusal's notes, such as a near miss, in refusal.notes

### 0.2.0 (2026-11-24)

Hostname mapping and TLS fronts in run

run in webprobe-core takes mapHost, resolving exact hostnames to loopback inside
the run, and tlsHost, fronting those hostnames with run-scoped TLS; they pass
--map-host and --tls-host, which webprobe 0.2.0 adds.

#### Added

- Map exact hostnames to loopback with the mapHost option
- Front a mapped hostname with run-scoped TLS using tlsHost

### 0.1.0 (2026-11-15)

Baseline of the TypeScript packages

## webprobe

### 0.6.0 (2026-12-13)

Budget shares for single-tenant hosts

A single-tenant host such as a CI runner sets the lease budget's shares of its
memory and CPU with WEBPROBE_BUDGET_MEMORY_PERCENT and
WEBPROBE_BUDGET_CPU_PERCENT, so a 2-core runner fits a full browser.

#### Added

- Set the lease budget's shares of a single-tenant host

### 0.5.0 (2026-12-13)

Text waits, history commit, luminance, captures

Wait on an element's text; back and forward honour wait-until=commit; a
Ctrl-click tab binds to popup and bare click modifiers are held; read a shot's
relative luminance; capture a document navigation, mailto and tel included.

#### Added

- navigation captures the URL of a document request, mailto: included
- pixels luminance reads the relative luminance of a shot or colour
- wait-text waits for an element's text to satisfy a comparison

#### Fixed

- back and forward accept wait-until=commit
- a popup block binds the tab a Ctrl-click opens; click modifiers apply
- A source that leaves a process on its output has not answered

### 0.4.0 (2026-12-13)

Fetch to file, secrets by reference, more checks

Fetch a response body to a file byte-exact; name secrets by reference, failing
closed; check regex matches, absent requests, response headers and JSON; iterate
JSON with each; take matrix axes from a host file.

#### Added

- Check that every regex match in a text satisfies a comparison
- Bind a default for a let whose reference names an absent key
- Take a matrix axis's values from a host file read before the lease
- Quote field names in references and filter or interpolate json-paths
- each iterates JSON records and objects, with addressable fields
- eval awaits a promise on full and refuses one by name on light
- expect-no-request checks that no matching request is sent
- http binds a manual redirect's 3xx and a binary answer's bytes and head
- A response read-back binds the browser's headers and JSON body fields
- The latest matching route wins, and route takes method= and body=
- Fetch a response body to a file byte-exact, whole and within a ceiling
- Name a secret by reference: from op, the environment or a command
- Solve challenges and CAPTCHAs by default when a CapSolver key is set

#### Changed

- A step's label takes its references' values when it runs

#### Fixed

- Refuse a bad literal matches pattern at vet; describe it as unanchored
- A run with no managed browser names the install command
- Children take signals, a step ends what it left, a fetch by origin
- Fetch keeps its session on its site, bounds waits, checks body length
- A list a path names compares under count-eq and contains-any at run time
- A secret binds only a whole answer, never one the step cut short
- Secrets by reference fail closed on a source's status and answer
- Secret sources take SIGTERM, refuse huge answers, resolve each ref once
- The session reader refuses every field the wire contract types wrongly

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

### 0.1.0 (2026-11-15)

Baseline of the webprobe command line
