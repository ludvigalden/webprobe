# CLI invocation

The input is always one KDL document on stdin. webprobe reads stdin
itself, bounded by a size cap of 1 MiB (1 048 576 bytes), and writes the bytes to `input.kdl` in
the run's artifact directory before it validates the document or asks
for a lease. An input over the cap, or an `input.kdl` that cannot be
written, is an infrastructure failure (exit 4), never a run. A session
holds the same 1 MiB cap per `run` segment and a 16 MiB cap per command
line; `hello` reports both (`max_document_bytes`, `max_line_bytes`).

## Verbs

| Verb                                                | Does                                                                                                                             | Lease / browser |
| --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | --------------- |
| `webprobe vet`                                      | validate the document and its plan; every refusal happens here                                                                   | no              |
| `webprobe run`                                      | validate, queue for a lease, execute, report, release                                                                            | yes             |
| `webprobe session`                                  | hold one lease and drive it from NDJSON commands on stdin, releasing on close, end of input or signal (see `js_packages.md`; the wire's schema and framing: `session_wire.md`)     | yes             |
| `webprobe explain`                                  | print the resolved plan: steps, class, variables — not built yet                                                                 | no              |
| `webprobe schema`                                   | print or write the document schema this build carries: `--list` (files, version, digest), `--out DIR` (the files), `--digest` (see below) | no              |
| `webprobe status`                                   | report, read-only, the ledger, grants, queue, budget and learn files a run would use; the answer prints before any non-zero exit | no              |
| `webprobe probe`                                    | probe each grant's liveness three ways (alive, stale, gone); an unprobable entry is omitted and named, never read as free        | no              |
| `webprobe doctor`                                   | read-only report on the managed installs, overrides, relmap's served builds, policy state, the ledger and the runs root; any failing check exits 4 | no              |
| `webprobe capabilities`                             | print, read-only, which browser classes this host can offer, as one stable object (`--format json`); takes no ledger, starts no browser, contacts no network | no              |
| `webprobe warm`                                     | have relmap install or serve the pinned build of a class and verify it, so a later run finds it in place; no lease, no launch; exit 0 ready, 4 unavailable | no              |
| `webprobe browsers install`                         | install webprobe's own checksum-pinned chromium or lightpanda build, downloading it or adopting a pre-downloaded `--artifact`    | no              |
| `webprobe browsers list`, `webprobe browsers prune` | list or remove managed browser builds                                                                                            | no              |
| `webprobe prune`                                    | remove old run directories; a dry run unless `--apply` is given                                                                  | no              |
| `webprobe runs pin ID`                              | copy a finished run into a `pinned/` tree that `prune` never touches                                                             | no              |
| `webprobe runs rm ID`                               | remove exactly one finished run directory from the runs root; refused while it is live                                           | no              |
| `webprobe diff RUN-A RUN-B`                         | compare two captured runs' step results, aligned by step path; read-only over the run trees                                      | no              |
| `webprobe relmap-library`                           | print the carried library webprobe hands relmap when it asks for a browser build                                                 | no              |

Run `webprobe vet` before handing a document to `run`. An invalid
document is refused before any browser is requested, and `vet` exits
with 0 (valid), 2 (refused), 4 (infrastructure) or 6 (usage) only.
Each refusal names its source, line, column, code and message. Where the
reader has more to say, such as a near miss (`did you mean contains?`),
the text encoding prints it on an indented `note:` line beneath, and the
structured encodings carry a `notes` list on the refusal record. The
list is absent when there is nothing to say.

`vet` takes `--root`, `--engine`, `--format`, `--level` and
`--providers FILE` with the same meaning as on `run`. A manifest named
by `--providers` or `$WEBPROBE_PROVIDERS` is validated even when the
document calls no provider, so `vet --providers FILE` checks a
standalone manifest under any file name; a manifest that fails is a
refusal (`provider-manifest-invalid`, exit 2).

`vet` needs no ledger: it mints its interim run id from kernel
randomness plus a timestamp and records nothing. `run` does need a
usable ledger location and exits 4 (`ledger-unusable`) without one.
The ledger root is `WEBPROBE_LEDGER` when set, else `/run/webprobe`,
else `/tmp/webprobe`.
The lease budget's shares of the host are 20% of memory and 40% of
CPU unless `WEBPROBE_BUDGET_MEMORY_PERCENT` or
`WEBPROBE_BUDGET_CPU_PERCENT` replaces them (1 to 100; anything else
exits 4 `budget-override-invalid`), for a single-tenant host such as a
CI runner (`queueing_and_leases.md`).

## The schema and its compatibility

`webprobe schema` takes exactly one mode, and none is a usage error
(exit 6):

- `--list` prints `schema webprobe version N digest sha256:<hex>` and
  then the 15 file names.
- `--out DIR` writes those files into `DIR`, which is created when it
  does not exist and must otherwise be empty; a non-empty directory, or
  a path that is no directory, is refused (exit 6) before a byte is
  written, and a file is never overwritten.
- `--digest` prints the tree digest alone.

`--json` prints one object instead of lines: `schema_version`,
`schema_digest` and, except for `--digest`, `files` (each `name`,
`bytes` and `sha256`) and, for `--out`, `out`. `webprobe --version
--json` prints `{"webprobe": VERSION, "schema_version": N,
"schema_digest": "sha256:<hex>"}`. The same version and digest ride the
session's `hello` (`schema_version`, `schema`) and `capabilities`
(`schema_version`, `schema_digest`), so a host records which schema it
vetted against.

The digest is kdlith's canonical tree digest of the written-out files:
`kdlith sources list` over a manifest whose `source webprobe dir="DIR"`
names the `--out` directory prints the same value, and it is what a
consumer pins the tree by. The written files import each other from
the tree's root (`import "/header.kdl"`), so a consumer vets against
them with `--source webprobe=DIR` and `--schema DIR/webprobe.kdl`, from
any project.

What a consumer may rely on, for a schema `version="N"`:

- N changes only on a breaking change: one that makes a document
  accepted under N refused or read differently.
- Within N the schema grows additively and nothing else: new optional
  properties, new nodes, new enum members at the end of a list, new
  refusal codes. Nothing is removed, renamed or retyped, and no default
  changes.
- A deprecated construct stays accepted for one major.
- Refusal-code spellings and exit codes are part of the contract.
- Every document the compatibility corpus holds, `schema-compat/` in
  the webprobe repository, is accepted under every release of N.
- A JSON contract under `contracts/` carries its major in the file
  name, `-K.schema.json`. A breaking change publishes `-(K+1)` beside
  the old file, with a note. A new property is additive only in an
  open object, one that allows unknown keys; a reader ignores keys it
  does not know. A contract may gain branches at the end of an `anyOf`,
  and at the end of a `oneOf` whose branches each require one property
  in an object schema and pin it with a distinct `const` string (an
  event's `type`), so a reader treats a value of that property it does
  not know as other. Removing or reordering branches is breaking, and
  so is any widening under `not` or `if`, in a `contains` bounded by
  `maxContains`, or in a branch of a `oneOf` no such property tells
  apart.

The promise is checked as far as the compatibility corpus and the
code lists reach. A lock,
`schema-compat/compat.lock.json`, records the corpus, its expected
answers, the refusal and exit code lists and the contracts. The
`schema-compat` lint fails a change to any of them unless the change
bumps N, adds the note `schema-compat/notes/N.md` and reopens the lock
in the same change (`cargo run -p xtask -- compat --update`; a new lock
needs `--init`). A schema edit that no corpus document exercises passes
every check, so widening the corpus widens the guarantee.

### Pinning

The digest changes on every schema change, additive or not. Pin a
revision of webprobe and its digest, and compare
`webprobe schema --digest` against the pin. A newer revision within N
accepts every document an older one accepted, so moving the pin inside
N needs no change to documents. Moving it to N+1 means reading
`schema-compat/notes/N+1.md`, which says what broke and how to migrate.

### History

Version 1 was published on 8 December 2026 with the same promise and
was not checked. It was superseded about seven hours later: version 2
made the breaking changes below. The lock and lint were added after
version 2 existed, and the first lock is opened at version 2. From
there the promise holds as far as the corpus and the code lists reach.

Version 3 (27 December 2026) is breaking in two ways, and
`schema-compat/notes/3.md` is its note. Vet refuses a children block
that holds no node on a node that takes none, such as `goto "…" {}` or a
block with every step commented out (`KDLITH-BND005`): remove the block,
or drop it whole with `/-{ … }`. And it refuses an unquoted value that
`//` cuts short after a `:`, such as `goto http://host`, which reads as
`http:` (`value-cut-by-comment`): quote it. Both apply to provider
manifests too.

Version 2 is breaking in two ways, and `schema-compat/notes/2.md` is
its note. Vet refuses a scalar operator over
a bare reference to a read that always binds a record or a list
(`list-compare-mode`, see `document_anatomy.md`), which version 1
accepted and the run then failed. And a `retry-until` or `repeat …
until` binds the names of its held poll or pass after the loop, so a
later step that binds one of those names again is refused as
`rebinding`.

## Flags on `run`

| Flag                                 | Effect                                                                                                                                                                               |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--set NAME=VALUE`                   | binds a document `param`, for example `--set base=https://staging.example.test`; repeatable, last wins; a secret `param` needs at least 4 bytes, or the run exits 6 before any lease |
| `--set-env NAME=VAR`                 | binds a document `param` from the environment variable `VAR`, read once at startup; repeatable, last wins. The value is on no command line: prefer it to `--set` for every secret `param`, such as proxy credentials and tokens. An unset `VAR` exits 6 naming `VAR` and `NAME`, never a value; the secret rules of `--set` apply (a secret needs at least 4 bytes, a proxy credential the form `user:password`). Naming one `param` with both `--set` and `--set-env` exits 6 |
| `--root DIR`                         | the document root for imports and host-file reads                                                                                                                                    |
| `--class light\|full`                | treated exactly like a `class` declaration; it raises a light document to full, and a value that would lower a declared class is a refusal                                           |
| `--format text\|ndjson\|json\|agent` | the output encoding (default `text`; `agent` prints compact per-step verdict lines and one summary JSON object)                                                                      |
| `--level quiet\|steps\|trace\|debug` | the verbosity level (default `steps`)                                                                                                                                                |
| `--bail`                             | stop at the first non-passing matrix cell instead of running every cell; the cells left unrun are declared elisions                                                                  |
| `--lease-timeout DURATION`           | how long to wait in the queue for a lease (`ms`, `s` or `m`; default `10m`)                                                                                                          |
| `--providers FILE`                   | the provider manifest (see `providers.md`); also `$WEBPROBE_PROVIDERS`, or `webprobe-providers.kdl` at the document root                                                             |
| `--browser-path PATH`                | the full-class browser binary to launch, instead of the managed install (see `browser_classes.md`)                                                                                   |
| `--light-binary PATH`                | the light-class browser binary to launch, instead of the managed install (see `browser_classes.md`)                                                                                  |
| `--variant full\|headless-shell`     | which chromium build `class full` runs; the shell only by explicit selection, never automatically (`WEBPROBE_VARIANT`)                                                               |
| `--engine chromium\|firefox\|webkit` | which engine `class full` runs, beside the class; `chromium` is the default, an engine never combines with `--variant` or `--browser-path` (`WEBPROBE_ENGINE`)                       |
| `--attach ADDRESS:PORT`              | works in the chromium already running at this loopback debugging address instead of starting one; needs `WEBPROBE_ALLOW_ATTACH=1`. `session` takes it too (see below)                 |
| `--map-host HOST=ADDRESS[:PORT]`     | resolves one exact hostname to an IPv4 loopback address in the browser and `http` steps, connecting to `PORT` when given; repeatable, each hostname once (see below)                 |
| `--tls-host HOST`                    | reaches a mapped hostname over https through TLS the run terminates itself, in front of the plain-HTTP port its `--map-host` rule names; repeatable, each hostname once (see below) |
| `--max-solves N`                    | the per-process ceiling on the solving step: it is started at most N times (default `5`); `0` starts none, ever. `session` takes it too (see below)                                |

## The run tree's location

`--runs-dir DIR` is a global flag, accepted before or after the verb,
and `WEBPROBE_RUNS_DIR` is its environment form; the flag wins. It
chooses the runs root that `run`, `session`, `vet`, `diff`, `prune`,
`runs pin`, `runs rm` and `doctor`'s `runs-root` check all read and
write. `DIR` must be an absolute path: a relative or empty one is a
usage error (exit 6) and nothing falls back to the default, which is
`$XDG_STATE_HOME/webprobe/runs`. With a chosen root, the retention lock
that serializes `prune --apply`, `runs pin` and `runs rm` lives inside
it as `retention.lock` (which prune and `doctor` do not count as a
run), so those verbs need no state directory. `pinned/` stays under
the state directory: only `runs pin` writes it, and it refuses by name
(exit 4) when no state directory can be named; a run is pinned out of
whichever root was chosen.

Encoding and level are set only from the command line (or, for the
level, a `WEBPROBE_LEVEL` default below the flag). A document cannot
set either. Misused flags exit 6 before stdin is read.

## Mapping hostnames to loopback

A site whose local stack answers on its production hostnames runs
under `--map-host`: `--map-host account.example.test=127.0.0.1:8443`
makes the run's browser resolve `account.example.test` to
`127.0.0.1` and send its connections to port 8443, while every url,
`Host` header, cookie and origin keeps the hostname. Without a port
the url's own port is kept. Nothing on the host changes: no hosts
file, no resolver configuration, and no other process sees the
mapping. `*.localhost` resolves to `127.0.0.1` in every run without a
flag.

The mapping is deliberately narrow, and every misuse is a usage error
(exit 6) before stdin is read:

- the hostname is exact and lowercase, of at least two labels: no
  `*` or other pattern, no IP literal or numeric last label, and
  nothing under `localhost`;
- the address is an IPv4 loopback address (`127.0.0.0/8`); any other
  address, and any IPv6 address, is refused, so a mapped hostname can
  never reach another host;
- the port, when given, is `1..=65535`;
- each hostname is mapped once; a second rule for it is refused, never
  last-wins;
- only chromium takes the rules, so `--map-host` does not combine with
  `--engine firefox` or `--engine webkit`.

A document that runs on `class light` is refused under `--map-host`
after vet, before any lease, because lightpanda takes no resolver
rules; so is a document with a `lighthouse` step, because Lighthouse
runs a browser of its own that the mapping never reaches. Either way
nothing is launched. `http` steps resolve a mapped hostname exactly as
the browser does, every redirect included, so no request for it leaves
the loopback. `run.json` records the rules under `host_map` (each
`host`, `address`, and `port`, `null` where the url's port is kept),
and the launch's `argv` carries them after the `*.localhost` rule.

## Reaching a mapped hostname over https

A local stack usually answers plain HTTP, but a site written for its
production origin needs the browser at `https://account.example.test/`:
`__Secure-` and `Secure` cookies are only kept from an https origin,
and an origin check compares against the port-less
`https://account.example.test`. `--tls-host` gives the run exactly that
without changing the stack or the host:

```
webprobe run --map-host account.example.test=127.0.0.1:8080 \
             --tls-host account.example.test < journey.kdl
```

The run starts a TLS endpoint of its own on a free loopback port,
resolves `account.example.test` onto it inside the browser, and relays
the decrypted bytes unchanged to `127.0.0.1:8080`, the upstream the
`--map-host` rule names: the stack sees the browser's own `Host`,
`Origin` and `Cookie` headers, and the browser sees
`https://account.example.test` with no port. `http` steps to the
hostname take the same endpoint.

Trust is scoped to the run and to its one certificate:

- The certificates are made fresh for each run: a CA limited to
  exactly the `--tls-host` names signs one certificate naming exactly
  those names. Neither private key is ever written to disk; both live
  only in the webprobe process for the run, and the CA's is discarded
  once the certificate is signed.
- The browser trusts that certificate by its public key's hash alone
  (`--ignore-certificate-errors-spki-list`), never through a blanket
  certificate-error switch and never through a trust store: nothing is
  installed into the system, the user's NSS database or the profile.
  Any other certificate still fails, so a second hostname mapped onto
  another TLS server fails its navigation on the certificate.
- The endpoint answers only a client asking for its own hostname, so
  the pinned certificate never serves another name, and it speaks
  TLS 1.3 and HTTP/1.1 only. A plain `http://` url for the hostname
  reaches the endpoint and is refused.
- `http` steps trust the run's CA for the `--tls-host` names alone,
  with the ordinary certificate and hostname checks; every other
  hostname keeps the public roots.

Each `--tls-host` name needs a `--map-host` rule that names a port
(the upstream's), and is given once; anything else is a usage error
(exit 6) before stdin is read. Everything `--map-host` refuses is
refused here too: a light document, an engine other than chromium,
and a `lighthouse` step.

`run.json` records the endpoint under `tls`: the `hosts`, the pinned
`spki_sha256`, the certificates' `leaf_sha256` and `ca_sha256`, their
`not_before` and `not_after` dates, `private_keys` (`memory`), each
front's `listen` and `upstream` address, and, once the browser is
gone, the endpoint's `traffic` (connections, refusals and the first
refusal reasons). The public certificates are kept in the run
directory as `tls/certificates.pem`, the certificate first, then the
CA. The launch's `argv` resolves the hostname onto the endpoint and
carries the one pin; `host_map` records the rules as given.

A mapped hostname's `http` step never goes through a proxy named in
the environment (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`), with or
without `--tls-host`: the rule decides where it connects. Other
hostnames use the environment's proxy as before.

## Solving

The step's key is the environment variable `CAPSOLVER_API_KEY`. It is
bound as a secret of the run: it is in no record, log line or error, and
it reaches nothing but the step. A key shorter than the secret floor is a
usage error (exit 6) naming the variable, never the value.

Where the variable is unset or empty, `webprobe/solver-key.ref` under
`XDG_CONFIG_HOME` (else `~/.config`) may name a 1Password item: its first
line that is no `#` comment, an `op://VAULT/ITEM/FIELD` reference. It is
used only where `OP_SERVICE_ACCOUNT_TOKEN` is set, so no unlock is ever
asked of a person. `op read` runs only when a solve is about to be
started, once in a process, within what the step has left and at most 20 s.
Where it fails, as while the item is missing,
nothing is sent and the challenge is reported as it is without a key,
naming the item.

**`--declared-automation`** is off by default and left out of the help
listing; `run` and `session` take it. When it is on, webprobe makes clear
to the site's owner that it is automation and follows the owner's
instructions for automation.

**When a challenge page is not passed.** The `goto` step fails with
`navigation-failed` and the page's remaining steps do not run; an
`optional` on the step does not absorb it, and the failure is final
(`verdict.retryable` is false, since a re-run would only spend again on
the same site). The page shown is never presented as the document asked
for. A widget sits on the real page, which the navigation has already
reached: the page is left standing, and the step's log line is the whole
notice. A form that needed a token then fails on the site's own terms.

**Limits.** A site that keeps asking is stopped:

- `--max-solves N` is the per-process ceiling: the step is started at
  most N times in one run, whatever it meets. The default is `5`. A
  session is one browser, so its ceiling covers all its commands.
- One host gets two attempts, however they are reached: a reload, a
  redirect, a later navigation or another page. A third is never
  started.
- A challenge that comes back on a host after an attempt that reported
  success is a repeat. One repeat is tolerated, which is the host's
  second attempt; a second stops the run.
- An attempt the service fails is never retried.
- A challenge page is passed only through a declared `proxy`: without
  one the navigation fails, and the message says why.

Every stop is one line in the run's log and, for a challenge page, the
step's error: it names the host, the challenge and the counts, for
example `stopped: guarded.example kept asking: the page kind came back 2
time(s) after 2 solve attempt(s) had reported success; the per-target
limit is 2 attempts, so none is started and nothing more is sent for
guarded.example in this run`.

**Log lines.** Each attempt writes one line to the run's log, naming
its place and its outcome, for example
`webprobe: solving: solve 1 of at most 5: attempt 1 for guarded.example: the page kind: solved in 3412 ms`.
A limit, a missing key or a challenge with no task writes one line
saying so. An attempt is given the time the step's own `timeout` has
left; with none left nothing is started.

## Working in a running browser

`--attach 127.0.0.1:9222`, on `run` and `session`, starts no browser. It
works in the chromium that already listens at that debugging address,
with that browser's sign-ins, on class full. Start one with a port and a
profile of its own; chromium opens no port on the everyday profile:

```sh
chromium --remote-debugging-port=9222 --user-data-dir="$HOME/browser-for-webprobe"
```

Attaching is only ever asked for by name:

- The flag, on each command line. No document, no field on the session
  wire and no configuration turns it on, and a run that finds no browser
  of its own never falls back to it.
- `WEBPROBE_ALLOW_ATTACH=1` in the environment beside it; without it the
  command is refused (exit 6). A tool host that passes a tool only the
  variables its declaration names, as ctxmod does, decides there whether
  a tool may attach. Do not name the variable for a tool whose documents
  or arguments you would not let into that browser.
- A loopback address written as one, `127.0.0.1:PORT` or `[::1]:PORT`.
  A hostname is refused, `localhost` too.

What webprobe does there:

- Each page opens as a tab behind the one in front, and works there
  without taking the keyboard or the front of the window from whoever uses
  the browser. A tab a page opens comes to the front, as chromium opens it,
  and is closed at once, between two commands of a session too; one that
  opens inside a `download` block stays until the block ends. What the
  person types while it is in front goes to it, and their tab is in front
  again right after: the one brought into view last, or beside which the
  run's page opened. Of windows that stand side by side, Chrome does not say
  into which the person clicked since, so it may be the other one, and what
  they type next goes there. Three things are not given back: another
  program the person was in, which Chrome came in front of; a full screen;
  and a question of their own page (`confirm`, `prompt`), which Chrome
  answers with Cancel as its tab is hidden. Run a document that opens tabs
  in a browser nobody works in.
- A page of the run is left without Chrome's question about unsaved
  changes. Its own code still runs as it is left, but for `beforeunload`
  when webprobe closes it; in a named `context` a save it starts then can
  be lost with the context.
- A page that asks for a permission nobody has decided (notifications,
  place, camera, microphone, reading the clipboard, windows, MIDI, fonts)
  hears that the question was closed: on a hidden tab nobody sees it, and
  Chrome blocks a site after a few left unanswered. What the person
  allowed or blocked before holds. `print()` runs the page's own handlers
  and opens no dialog.
- What a page plays is heard, and a picture-in-picture window takes the
  keyboard for a moment.
- The run's pages count among the closed tabs `Ctrl+Shift+T` brings back,
  and push out the person's own. Those of a named `context` do not.
- A file that a link opens in a new tab stays in the run only inside a
  `download` block.
- On Linux a key that selects text (`Control+a`) replaces the selection
  the person would paste with the middle button.
- A page outside a named `context` is signed in as the browser is, and
  leaves what visiting does: cookies and storage, history, what it typed as
  suggestions for the field, a service worker, a line in the list of
  downloads. A `context` with a name is
  separate, starts empty, has a window of its own and is deleted at the
  end: prefer one wherever the run needs no sign-in.
- With several profiles open, the pages open in the one whose window was
  used last as the run began. Go over to another's while it runs, and the
  next page is not opened there: the run ends (exit 4).
- A person who has zoomed the browser on a site has zoomed the run's page
  there too, and a `target=` or `rect` shot then shows the wrong place: take
  `scope=viewport`.
- The browser's extensions work on a page outside a named `context` too:
  what they add to it is read with it, and their errors and requests count
  for the guards. So does the zoom the person set for a site: at 200 %, a
  `viewport` 1280 wide shows the page 640.
- The clipboard is the person's. `Control+v` is refused (below); a page or
  a key that copies replaces what they had copied.
- It closes the pages it opened and the pages those opened, also when
  it is interrupted or its terminal closes. It never closes the browser
  or any other page. A webprobe killed with `SIGKILL` or `SIGQUIT`
  cannot, and leaves its tab open. So does a page's own script that
  opens a tab with no opener, as a made-up Ctrl-click does: nothing tells
  that tab from yours.
- A `goto` takes `http`, `https`, `data:` and `about:blank` addresses
  alone, and none on the debugging port's number, whatever the host:
  there an address by itself closes or lists tabs. One of those that is
  not taken fails `host-refused`, another kind of address (`file:`,
  `chrome:`) `operand-invalid`, as in any run (exit 3), whatever variable
  it came through. A site
  that redirects the page to that port, or a script or link that takes
  it there, is stopped before the request is sent, and the run fails, as
  it does for a frame; what else the page loads from there (an image, a
  `fetch`) is stopped with a warning. Where else they lead is not checked.
- The lease is taken as for any run, so attached runs queue with the
  others, but the browser runs outside it: nothing measures, limits or
  ends it. The record says so as the `attached-browser` limitation and
  names no binary, and a result has no `cache_key`.
- The solving step is off.
- No shared or service worker is followed there: `route` does not answer
  what one asks for, and `guard external=block` and `expect-no-request` do
  not hear it.
- A password field's value is not read: the browser may have filled it in
  from what the person saved. `value` of one, also in a `list`, is refused
  (`host-refused`, exit 3), and so is `attr` of its `value`; so are `value`
  and `attr` of `value` of any custom element, which may hold one out of
  sight. A page that shows it as
  text or writes it into its markup, which `html` reads, and an `eval`, are
  not covered.

What would reach past its own pages is refused before the lease, by name
and place (exit 6; in a session, the command ends `invalid`):

| Refused | Why |
| --- | --- |
| `cookies`, `storage`, and an `eval` or `init-script` that names `document.cookie` or `cookieStore` | a sign-in would be copied into the run's records |
| `set-cookie`, `load-cookies`, `clear-cookies`, a session's `reset`, `run.reset` and `load_cookies_json` | they would change or end the browser's own sign-ins |
| `http`, `fetch` | they send the browser's cookies from a second client |
| `allow-hosts` | a worker or a socket of the browser's profile would go past the guard |
| `click` with `modifiers` or the middle button, `press` of a modified `Enter` or `Space` | they can open a tab with no opener, which nothing tells from yours |
| `press` of a paste (`Control+v`, `Meta+v`, `Shift+Insert`) | what the person copied would reach the page and the records |
| `popup`, `lighthouse`, `identity` | they set something for the whole browser, or need another one |
| `persistent-profile`, `extension`, `client-cert`, `proxy`, `ignore-https-errors`; `--browser-path`, `--light-binary`, `--variant`, `--engine`, `--map-host`, `--tls-host` | they belong to a browser webprobe starts |

The refusals keep a document from doing this by accident; they are no
sandbox. A signed-in page shows what the person sees, and `text`, `html`,
`eval` and a screenshot record it, as `value` does what a password field
holds behind its dots; so does an `eval` of `localStorage`,
where a site may keep a sign-in. A name that a variable or a script file
brings is caught as the script runs, and the step fails `host-refused`; a script
that spells `document.cookie` another way is not. Anything the document
clicks is done as the person. A socket or a worker, of any page open in
that browser, can still
reach the debugging port, as any program on the machine can. So can a
popup, a prefetch and a sandboxed or cross-site frame of a page the run
opens: they send a request there without the page seeing its answer.
Close the browser, or start it without the port, when you are done.

A file a page of the run saves lands in the browser's own download folder
first, whose setting webprobe leaves alone, and is moved to the run's
`downloads` once whole: the `download` step takes it as in any run, and one
no such step awaited is recorded as `page/saved-file` when the document or
the session's command ends. From a named `context` it goes to the run
straight away. What the person downloads meanwhile is neither read nor
moved.

A file is given all the time it takes: a page stays open until the server
has answered a click on a `download` link, and the run until each file is
whole. `timeout run-ms`, a session's own limits and an interrupt end the
wait. A file still coming then is ended, and a `warn` record with
`download-failed` names the file the run lacks, except after an interrupt,
which ends the run's record; so does one the browser
holds until the person says whether to keep it. While it waits, the run
says so on standard error every 30 seconds. A file can stay in the
person's folder all the same where the run is killed, or ends in one of
these ways before the server has answered, and where a script clicks a link
that is not in the page and the server takes its time: give the `download`
step a `timeout-ms` above that. Where the browser is set to ask where to save,
the run waits for the answer, and moves the file from the place chosen.

## The document root

Imports and host-file reads resolve against one document root, chosen in this order: `--root`, then the
document's `root` header item, then the working directory. Paths are
relative; an absolute path, a `.` or `..` segment, or a path that leaves
the root after symlinks are resolved is refused. Imports go one level
deep: an imported fragment file cannot import further.

The host reads are the values reads (`const-from`, `read-file`,
`glob`) and the files a step delivers: each `upload` file, a `route` or
`http` `body-file`, and an `init-script file=`. Every host read is
resolved and read by `vet`, before any lease, so the files must be
present under the root when the document is vetted. A missing file, or
an `init-script` naming neither script text nor a file
(`host-file-missing`), a `glob` matching no file, a `json-path` or
`pattern` selecting nothing, or an `init-script` file that is not UTF-8
(`host-read-unmatched`) is a refusal at exit 2, never a run-time error.
A run delivers the bytes vet read; an `upload` hands the browser the
file by path, so a file whose bytes changed after vet fails the run as
infrastructure (exit 4). A host path may interpolate
only values known before the lease: params (their default or
`--set`), plain `let` values and matrix axes (including an axis whose
values come from a host read, `axis id from="${routes.ids}"`, which vet
reads and counts before the lease; see `document_anatomy.md`). One built from a capture,
an `env` read, a provider answer, a loop variable or a secret is
refused (`host-path-unresolved`). Under `webprobe session` each
segment's host reads are vetted with it, and a refusal answers that
command `invalid`.

## Run artifacts

Every run gets one directory under
`$XDG_STATE_HOME/webprobe/runs/<runid>/` (falling back to
`~/.local/state/webprobe/runs/`), or under `--runs-dir` or
`WEBPROBE_RUNS_DIR` when one is given. The run
id is the id of the run's lease; `vet`, which leases nothing, uses an
interim id. The directory is the durable record of the run; there is no
other result store. All three record files carry `schemaVersion`, which
grows additively only.

```text
runs/<runid>/
├── input.kdl        the stdin bytes, verbatim
├── run.json         provenance: run id, input digests, root, class, lease,
│                    timings, exit, the resolved browser and how it was chosen,
│                    the nested-loop worst case (`loop_iterations`), and
│                    each file a host read took in with its digest
│                    (`host_files`)
├── events.ndjson    the per-step event stream, always at trace level
├── result.json      the end-of-run document, byte-identical to
│                    `--format json --level trace` output
├── shots/           screenshots, as PNG
├── downloads/       downloaded files
├── net/             the `har` capture and each `http` body saved with
│                    `save-body=#true`
├── audits/          each axe step's violation records, created by the first
│                    audit
└── logs/            the browser's own output (`browser.log`) and each
                     provider's standard error (`provider-<name>.log`)
```

`logs/browser.log` is the browser's standard output and standard error,
interleaved in one file as the browser wrote them, for a one-shot `run`
of either class and every engine. The browser writes into a private
file outside the run tree while it runs (no pipe it could stall on);
once it is gone, the last 256 KiB at most of what it wrote, cut forward
to the first whole line, is redacted against every secret the run bound
and lands in `logs/`. A browser killed mid-run leaves its last words
there. `run.json` declares it under `browser_log`:

```json
"browser_log": {
  "path": "logs/browser.log",
  "sha256": "…",
  "bytes": 333,
  "written_bytes": 361,
  "truncated": false
}
```

`bytes` and `sha256` describe the file as it landed, after redaction;
`written_bytes` is what the browser wrote; `truncated` is true when that
was past the cap and the oldest output went. A run that ends
`backend-crashed` or `backend-launch-failed` quotes the log's last three
lines in its reason, so the cause shows without opening the file. A log
that cannot be read, redacted or written fails a run that would
otherwise stand (`persistence-failed`, `redaction-failed`); a run that
already failed keeps its own reason. A run interrupted by a signal, and
a `webprobe session`, keep no browser log, and the log of a run in an
attached browser is empty: its output is not webprobe's to read.

`webprobe run < <runid>/input.kdl`, from the same document root,
reproduces a run. `events.ndjson` and `result.json` are written whatever
`--format` and `--level` say, so a `quiet` run still leaves full
evidence — `vet` writes the same three files. A declared artifact that
could not be written fails the run (exit 4, `persistence-failed`); a
missing file never passes silently. A refused document still exits 2:
the refusal outranks the infrastructure failure, and `run.json` names
what did not land.

## Comparing two runs

`webprobe diff <run-a> <run-b>` compares two captured runs over their
records alone — no browser, no lease, nothing written. Each operand is
a run id (resolved under the runs root) or a run directory path. Steps
align by their stable step path; the report carries, per step, whether
the verdict held (`same`) or moved (`change old → new`), the observed
and expected operand deltas on checks, and the steps only one side
holds (`missing`, `extra`), beside the run-level exit, class, check
count and elision-count deltas. Every encoding carries the same
records: the text encoding prints the per-step table, `ndjson` and
`json` carry them as structured fields, and `agent` prints the summary
object. Step durations are presentation, not verdicts, so two runs of
the same document differ in nothing: the wait family reports its
measured poll duration as a trailing `after N ms` on the observed
string, and a pair of observed strings that differs only in that
number compares equal — every other textual difference, including a
different state word beside the same number, still counts. `diff`
exits 0 when the runs
agree, 1 when they differ, 2 when a run artifact is absent, unreadable
or malformed (an interim `run.json`, a missing `result.json`, or two
records naming different exits), and 6 on command-line misuse.

A session's records carry each step's path without its command, since a
host may name its commands anew every time. Steps of one path are
paired in the order they ran: compare two sessions that sent the same
commands in the same order, or run the commands as documents of their
own.

## Browsers

The full class launches only webprobe's own pinned browser build —
served by relmap from its store, or installed by `webprobe browsers
install` — or an explicitly configured path. A
configured path that resolves into a browser cache shared with other
tools is refused. The release binary never bundles a browser. An
`--artifact` handed to `browsers install` is verified against the same
pin, its size and sha256, before anything is written.

### Managed installs

`webprobe browsers install` downloads a build pinned in webprobe's own
manifest — checksum and size, verified before extraction — and installs
it under the install root: `$WEBPROBE_BROWSERS_HOME` when set, else
`$XDG_DATA_HOME/webprobe/browsers/` (falling back to
`~/.local/share/webprobe/browsers/`). The download verifies its server
against webprobe's built-in roots or, when `SSL_CERT_FILE` or
`SSL_CERT_DIR` is set, against the certificates they name and those
alone, as OpenSSL and curl read them; a host whose egress proxy
re-signs TLS names its CA bundle there. Verification is never switched
off, and a store either variable names that cannot be read or holds no
certificate refuses the install before anything is written, rather
than falling back to the built-in roots. The pin is checked whatever
the roots. Each version gets a directory
with an `INSTALL_INFO` record; a `current` symlink names the active
version, and installs never overwrite a version that verifies. A
re-install of the pinned version re-verifies it instead of downloading.
`webprobe browsers list` reports installed versions and which one is
current. `--manifest-file` installs from a local manifest instead of
the embedded one; it is refused unless `WEBPROBE_BROWSERS_HOME` points
at a non-default root, so a local manifest can never replace the
production pins.

A run that finds no managed lightpanda fails with `lightpanda-missing`
and installs nothing: a run never downloads by default. A host that
wants the first light run to install the pinned build sets
`WEBPROBE_INSTALL_ON_FIRST_USE=lightpanda` (a comma list, so other
names can join it later; an unknown name is ignored). The run then
performs `webprobe browsers install --lightpanda` as above, with the
same pin, checksum and certificate rules, writes a note on stderr, and
resolves again; an install that fails is `lightpanda-missing`, naming
the cause. Only the `no managed lightpanda is installed` case installs:
a binary given by `--light-binary` or `WEBPROBE_LIGHT_BINARY` that is
missing or unusable is still refused, never replaced by a download. The
variable has no flag form and is read by `run` and by `session`.

### Served builds

When relmap is found — `RELMAP_BIN` (an absolute path to the
executable), else `relmap` on `PATH` — a run with no override asks it
for the class's build before looking at the managed install:

```sh
"${RELMAP_BIN:-relmap}" tools path --json --library - webprobe-browsers.chrome
```

with the carried library on stdin. webprobe's build generates that
library from the same manifest the managed install reads, one recipe
per pin (`webprobe relmap-library` prints it), so the builds relmap can
serve are exactly the ones webprobe pins, and a host with relmap keeps
one copy of each build in relmap's store, shared by every program that
asks for the same download. The answer is used only when it names one
executable that still hashes as relmap recorded and one download that
is the manifest's pin for this platform, by url, sha256 and size; the
entry's hold file is held shared for the run, so `relmap store gc`
leaves it alone. `run.json` records `browser.source` as `served`, with
relmap's answer under `browser.served`.

When relmap is found but cannot serve the build (its exit 3), the run
stops with `browser-served-refused`, naming relmap's cause; the
managed install is never used in its place. A relmap that refuses the
request as malformed (exit 2, as a relmap without serving does) is an
infrastructure failure. A `RELMAP_BIN` that is empty, relative or names
no executable is refused, never ignored. Only when no relmap is found
does a run use the managed install. A served build holds no per-run
policy: a `client-cert` or `force-extension` on one is refused with
`policy-write-refused`, as on an override. The macOS chromium builds
are not in the carried library (relmap cannot name the app bundle's
executable), so on macOS class full uses the managed install.

### Capabilities

`webprobe capabilities [--format json]` tells a host what it can offer
without parsing `doctor`'s text. webprobe itself takes no ledger lock,
starts no browser, contacts no network and writes nothing. relmap,
when found, is asked once for both classes with `--no-install`, and it
may create its own hold file and record the choice in the lock of a
map root it is run in (it runs from the caller's directory, as a run
runs it). It exits 0 whenever it could compute the object, whether or
not anything is available: availability is data, and `doctor` keeps
the fail-closed verdict. `--format json` prints the verdict document,
with the object under `verdict.capabilities`; `doctor --format json`
carries the same object, computed by the same function, and reflects
`doctor`'s own `--browser-path` and `--light-binary` flags where
`capabilities` reads their environment variables only.

The object describes what a run would resolve: it reads
`WEBPROBE_VARIANT` and `WEBPROBE_ENGINE` as `run` does (an unusable
value is usage, exit 6), so with `WEBPROBE_VARIANT=headless-shell` class
`full` reports the headless shell, and with `WEBPROBE_ENGINE=firefox`
it reports firefox.

```json
"capabilities": {
  "schema": 1,
  "webprobe": "0.2.0",
  "schema_version": 3,
  "schema_digest": "sha256:<the digest `webprobe schema --digest` prints>",
  "platform": "linux-x64",
  "lease": {"supported": true, "cgroup": "v2", "budget": {"mem_mib": 2735, "millicores": 1600},
            "cause": null, "remedy": null},
  "classes": {
    "light": {"available": true, "source": "served", "engine": "lightpanda", "version": "1.0.7",
              "variant": null, "download_bytes": null, "cause": null},
    "full": {"available": false, "source": "installable", "engine": "chromium", "version": "156.0.8078.73",
             "variant": "full", "download_bytes": 201336602, "cause": null, "other_engines": []}
  },
  "features": []
}
```

- `schema` is the object's own version. Fields are only ever added
  within one; a consumer ignores a field it does not know.
- `platform` is `<os>-<arch>` in the manifest's spellings
  (`linux-x64`, `linux-arm64`).
- `lease.supported` is false when the host cannot hold a lease, with
  `budget` null, `cause` the error text and `remedy` a concrete fix
  where one is known (for a missing cgroup delegation, the
  `systemd-run --user --scope` one; otherwise null); a host that
  reports it must not offer `browser` at all. `cgroup` is `v2`, `v1`
  or null (no cgroup filesystem mounted, or not Linux). The check
  reads the cgroup tree and the host probe; it creates no slice.
- Each class reports exactly the tokens a build is identified by:
  `engine`, `version` and `variant`, plus where it comes from.
  `source` is `override` (`WEBPROBE_BROWSER_PATH` or
  `WEBPROBE_LIGHT_BINARY` names a usable binary; its `version` and
  `variant` are null), `served` (relmap serves the pinned build now),
  `managed` (a recorded install under the install root is current),
  `installable` (relmap would download the pin on first use) or
  `missing`, with `cause` saying why and what to do.
- `available` is true for `override`, `served` and `managed`, which a
  run can use as they stand, and false for `installable`, which first
  downloads. An installable class reports `download_bytes`, the size
  of the pinned download in the manifest (null where nothing is
  downloaded). The order of preference is the order a run takes:
  override, then relmap, then the managed install; a relmap that
  refuses is `missing` with its cause, never the managed install.
- `classes.full.other_engines` lists the other engines installed under
  the install root (firefox, webkit), each in the shape of a class
  object; an install that is broken is listed unavailable with its
  `cause`, and the list is empty when there are none. They are not
  advertised by default: they are selected only with `--engine`, and
  `doctor` reports each as its own `current:*` check. Builds relmap
  would serve for them are not asked about here.
- `features` names what this build has, as dotted names that only ever
  grow (`[]` today); a consumer treats a name it does not know as a
  feature it does not use.

What a host maps this to is in [Footprint for hosts](distribution.md#footprint-for-hosts).

`capabilities` does not re-hash a binary: an installed build is judged
by its record (the pin it names, the manifest's size and digest) and its
binary being an executable, and the in-use lock a run takes read-write
being takeable, so an install root on a read-only filesystem is
`missing` with the cause. A run's own refusal is authoritative, and
`doctor` and `warm` verify the hash. It can be stricter than a run for
installs from a local mirror (an install the embedded manifest does not
pin is reported `missing`), a false negative that fails closed. An
install root that cannot be had at all (no `HOME`) is the managed
install's cause only: an override or a served build is reported as
usual.

The cost is the relmap question: `capabilities` itself answers in
about 2 ms, and the one ask of relmap is a process start of its own,
so with relmap on `PATH` the median is about 52 ms (release build,
cwd outside any `map/`; relmap reads the map of a repository it is run
in, which takes longer). A host that needs the answer faster asks
without relmap on its `PATH`, which reports every class `managed` or
`missing`.

### Warm

`webprobe warm [--class light|full]` makes the pinned build ready
before a run needs it, so a host can do it in the background while
other work continues. Without `--class` both classes are warmed. It asks
relmap for the build, with the download this once allowed, and
verifies it as a run does before launching: the answer must be the
manifest's pin for this platform, and its binary must hash as relmap
recorded. With no relmap it verifies the managed install the same way.
It takes no lease and launches no browser. An override given by
environment is checked and reported as the source.

Exit 0 means every class asked is ready; exit 4 means one is not,
naming the cause (and its code, such as `lightpanda-missing`,
`browser-install-missing` or `browser-served-refused`) on stderr and
in the verdict; with no relmap and no managed install the cause names
both and the remedy. `--format json` carries `warm`, a list with one
`{class, ready, source, engine, version, cause}` object per class asked
(`cause` only when not ready; `source` and `version` null then).

The first run on a cold host downloads the build into relmap's store
(or `browsers install` into the install root), then queues for lease
admission, then launches. `warm` takes the download off the first run.
Measured medians are in [Footprint for hosts](distribution.md#footprint-for-hosts).

### Pruning

`webprobe prune` and `webprobe browsers prune` are dry runs by default;
`--apply` acts, and `--apply` without a selector deletes nothing. Every
candidate is containment-checked before anything is deleted, and
anything live or of unknown liveness is refused, never removed. A
leased run's liveness is its grant's lock. Every run also locks its own
run directory (`run.lock`) for its lifetime: where the grant's lock is
gone (a vet has none, and a restart clears the ledger's directory),
prune proves a run dead when that lock is free and its `run.json` holds
a verdict. A run of webprobe 0.6 or earlier has no such lock, so after a
restart its directory is yours to delete. A killed run has no verdict;
`runs rm` removes it. An
unusable ledger is an infrastructure failure (exit 4). `webprobe prune`
tiers finished runs by age and outcome, never touches pinned runs, and
writes a log of every apply. `webprobe browsers prune` keeps the
`current` build of each kind and any build a run holds in use;
`--keep-last N` selects the rest. `webprobe runs pin ID` byte-verifies
a finished, non-live run into the `pinned/` tree, which pruning never
touches; pinning the same run twice is refused. `webprobe runs rm ID`
removes exactly one run directory: `ID` must be a canonical run id (a
path or `..` is usage, exit 6), the entry must be a real directory of
the runs root (a symlink is never followed or removed), and a run whose
grant or `run.lock` is held, or whose liveness cannot be proved, is
refused with `run-live` (exit 4). It prints what it removed.

### Doctor

`webprobe doctor` is read-only and fails closed: any failing check
exits 4. It reports whether a run would ask relmap (`relmap`) and, when
it would, what relmap answers for each class (`served:full`,
`served:light`), asked with `--no-install` so nothing is downloaded: a
served build, re-hashed; `installable`, which a run installs first; or
relmap's refusal, a failing check. It verifies each managed install against the manifest pin
(record, binary hash, branding and policy path), follows each
`current` link, proves the install root and every override stay outside
the shared browser cache, reports the override state for both classes,
reports the per-install policy state — including the shipped
client-certificate line, reported as `limited`:

> `client-cert on class full realizes a per-run policy as root: the
browser enters a private mount namespace and reads the per-run policy
over the install's recorded path; a caller that is not root refuses
with policy-write-refused`

— and names the ledger `run` would use (without creating it) and the
runs-root size against its soft ceiling. `--launch` adds a leased
version probe of each `current` build.
