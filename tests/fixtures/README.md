# Fixtures

`vet/` is the fixture suite for `webprobe vet`. Each category directory
holds documents and an `expect.txt`. One line per case gives the exit
code and the diagnostic codes, compared as a set; `-` means none:

```
case                exit  codes                options
tol.kdl              2    tol-without-approx
minimal.kdl          0    -                    stdout="class light (declared)"
```

The options are:

- `root=<dir>` sets the `--root` the document is vetted under (the
  default is the manifest's directory); `root=none` passes no flag.
- `doc=<file>` names the document fed on stdin when the case id is not
  a file.
- `stdin-size=<n>` pads stdin to `n` bytes.
- `state=file|runs-file|unset` breaks the state directory before the
  run.
- `ledger=file|relative|reused|unset` breaks the case's ledger: a file
  where the directory belongs, a relative `WEBPROBE_LEDGER`, an
  `issued-ids` log that lists one id twice, or no `WEBPROBE_LEDGER` at
  all. `unset` is refused for a `verb=run` case, which would otherwise
  reach a default ledger root.
- `runs=<n>` sets how many run directories must exist afterwards.
- `root-unchanged=<dir>` requires the tree under `<dir>` (relative to
  the manifest's directory) to come out of the run as it went in: the
  same paths, kinds, sizes, sha256 digests and mtimes, so a file
  written and removed again, or rewritten with the same bytes, fails.
- `args="…"` replaces the command line.
- `level-env=<value>` sets `WEBPROBE_LEVEL` for the run.
- `env=NAME=VALUE` sets one more environment variable for the run, for
  a `--set-env` case; the value is a fixture's stand-in, never real.
- `file-has=REL~TEXT` requires the case's REL to hold TEXT (`%20` is a
  space): a stand-in's own request record, so a case whose stand-in
  was never asked cannot pass.
- `max-ms=<n>` requires the run to take at most n milliseconds.
- `path=DIR` puts the case's directory DIR (relative to the manifest's
  directory) first on the binary's `PATH`: a stand-in program lives
  there that only `PATH` can name, such as the `op` a `secret "op://…"`
  step reads through.
- `env-file=NAME=REL` is `env=NAME=VALUE` with the value read from
  the case's REL.
- `providers-env=<file>` sets `WEBPROBE_PROVIDERS` to that file,
  relative to the manifest's directory.
- `server=FILE` starts the case's FILE, a stub HTTP server under
  `/usr/bin/python3`, on a free loopback port given as
  `WEBPROBE_SERVE_PORT`, waits bounded until it listens, and binds
  `--set origin=http://127.0.0.1:<port>` for the document — or, for a
  `verb=session` case, which takes no `--set`, replaces the text
  `{origin}` in its command stream by that origin. It is stopped when
  the run returns.
- `file-has=REL~TEXT` requires the case's REL to hold TEXT (`%20`
  is a space): a stub's request record.
- `run-file=REL~GOLDEN[,REL~GOLDEN…]` requires each REL in every run
  directory to be byte for byte the case's GOLDEN, and `result.json`
  to record it as an artifact with the file's own `sha256` and `bytes`.
- `run-tree-lacks=REL,…` requires no run directory to hold REL.
- `record-lacks=TEXT` requires neither stream nor any record file
  (`events.ndjson`, `result.json`, `captures.ndjson`, `run.json`)
  to hold TEXT.
- `record-has=TEXT` requires every run directory's record files to hold
  TEXT: a statement a step owes a caller that reads the record and
  nothing else, as a step error's message is read there in the
  structured encodings.
- `stdout=` and `stderr=` give text the stream must contain;
  `stdout-lacks=` gives text stdout must not contain.
- `min-ms=<n>` and `max-ms=<n>` bound how long the run took: a step
  that waits for an answer that never comes ends by hanging, which no
  exit code shows, and `max-ms=` names it.
- `levels=all` runs the case at all twelve `--format` × `--level`
  combinations, and every run must meet the same expectation. In the
  `ndjson` and `json` encodings, refusal codes are read from the
  structured `step` events and `stdout=`/`stderr=` are not checked.
- `defect=<name>` marks a case that asserts today's refusal under a
  known upstream defect listed in `defects.txt`.
- `fsize=<blocks>` runs the binary under a file-size limit of that many
  512-byte blocks, with `SIGXFSZ` ignored, so a larger write fails for
  real.
- `fault=entropy|clock` loads the harness-built preload library through
  `LD_PRELOAD`, armed by `WEBPROBE_FIXTURES_FAULT`: `entropy` makes
  `getrandom` refuse the run id's 10-byte read with `ENOSYS`, `clock`
  makes `CLOCK_REALTIME` read before the epoch. The library is compiled
  from `fault/preload.rs` by `rustc` into the run's scratch directory,
  so the suite needs `rustc` on `PATH`; the product gets no
  fault-injection switch of its own.
- `probe-broken=pressure` runs the binary in a private mount namespace
  with the PSI tree hidden by a tmpfs, so the vet probe's read of
  `/proc/pressure/memory` genuinely fails. The namespace is the
  harness's, never the product's, and needs `unshare` and mount
  privileges, which the root suite run has.
- `unpersisted=<file,…>` names run-tree record files that must be
  absent, and that `run.json` must list under `unpersisted`.
- `run-json=` gives text `run.json` must contain; `run-json-also=` is
  a second such text.
- `run-field=PATH=VALUE` pins one `run.json` field, PATH dotted
  (`meters.net.requests`), by its JSON spelling (`null`, `true`, `7`),
  `~PREFIX` for a string that starts with PREFIX (`cache_key=~sha256:`),
  or `%PCT:N` for a number within PCT percent of N; `run-field-also=`,
  `run-field-more=` and `run-field-last=` are further ones.
- `run-product=A=B*C` pins the `run.json` number at dotted path A to the
  exact product of the numbers at B and C.
- `net=mixed|origins` makes the CDP stand-in raise synthetic network
  events right after its first `Network.enable` answer: `mixed` is five
  counted requests (one failed, 3300 bytes in) beside an ignored data
  URL (`mixed:N` has N bytes in in all, N above 2300, so a case can
  pick a figure no other number of the run equals); `origins` is
  twenty origins of 10 to 200 bytes in.
- `pages=catalog` makes the CDP stand-in serve a paginated catalog
  (with `light=cdpstub`): three pages of four `li.item` rows, an
  `a.next` link on the first two, one item listed on two pages, and a
  node click on the link turns the page. It answers only the exact
  script shapes the light class's css floor sends, so the document uses
  `css=` locators; the full class's real browser runs the same
  documents in the drive suite.
- `witness=<pair>` or `witness=<code>` marks the vet case that
  constructs a precedence pair or reaches an exit row; the ledger must
  list it as `binary` with this case.
- `signal=INT|TERM` sends that signal once the binary reaches the
  point `at=` names, observed in the process, never timed: `stdin`
  (stdin stays open, so the read blocks), `stdout` or `stderr` (that stream is a pipe filled
  before the binary starts, so its first write blocks). The harness
  first checks that both signals are blocked in the binary, so the
  default action cannot answer for it. With `after=<text>` the held
  stream starts empty: the harness reads it until `<text>` has been
  written, then fills it, so the next write after that text blocks. With
  `at=run-file` and `run-file-size=REL~BYTES` the signal is sent once a
  run directory holds REL with at least BYTES bytes: the point where a
  step stands mid-write (`fetch/fetch-sigterm-mid-body`).
- `closed=stdout` gives the binary a stdout whose reader is closed, so
  every write to it fails before the signal.
- `cwd-byte=<hex>` runs the binary from a fresh directory in the
  manifest's directory whose name ends in that raw byte; with
  `root=none` it becomes the document root, which need not be valid
  UTF-8.
- `verb=run` runs `webprobe run` instead of `vet`, and adds the lease
  checks below; `lease-timeout=<duration>` passes `--lease-timeout`.
- `blocker=yes` holds a grant in the case's ledger for the length of
  the run, reserving the budget less 32 MiB, so the run must queue. A
  blocker not granted within 10 s fails the case.
- `granted=yes|no`, `outcome=granted|refused|timeout|none` and
  `queued-min=<ms>` state what a `verb=run` case's lease did;
  `ticket-lock=yes` requires the run's ticket lock file to remain.

After every `verb=run` or `verb=session` case the ledger holds no grant or ticket
record; the run's grant lock exists exactly when it was granted; no
revocation marker names it; the scope `run.json` names is gone; and
`run.json` carries `grant` (its id is the run id, or null),
`queued_ms`, `queue_outcome`, `class`, `class_source`,
`peaks.memory_bytes` (a number exactly when granted), the exit code
and `artifact_path`, the run directory.

- `verb=session` runs `webprobe session` from the case's directory
  with the case's document as its NDJSON command stream, under the
  same lease checks as `verb=run`. `wire=<file>` names the file in the
  case's directory that judges the events it writes, one expectation
  per line: `types a,b,…` (those event types occur in that order),
  `statuses a,b,…` (every result's status, exactly), `<type>[#n|#last]
  <path>=<value>` (a dotted field of the first, nth or last event of
  that type; the value is its JSON spelling, `~PREFIX` a string
  prefix, `present` or `absent` the key itself), `lacks <text>` (raw
  stdout must not hold it), `secret <text>` (absent from both streams
  and the state tree) and `partition` (the meter scopes partition the
  session's whole). `stdin=hold` keeps stdin open after the stream,
  so the session must end itself (killed after 60 s);
  `status-after=empty` runs `webprobe status --format json` over the
  case's ledger afterwards and requires it to list no grant.

Beside the run's own checks, a `verb=run` case may ask for these
(W8):

- `jar=<path>` holds the file a `cookies save=` wrote under the case's
  root to `contracts/webprobe-cookie-jar-1.schema.json` (the harness's
  own validator reads the keywords the schema uses and fails on any
  other), requires its `saved_at` and `urls` (`jar-urls=none` waives
  `urls`), and requires the run's `result.json` to carry the
  `cookie-jar` artifact whose `jar_sha256` is the file's digest.
- `secret-absent=<text>` requires the text to be in neither stream nor
  any file of the run's state tree.
- `trace=methods` judges the stand-in's CDP trace by name: `trace-has=`
  lists the lines that must appear (`|`-separated; a method alone, or
  `Emulation.setUserAgentOverride ua=… lang=…` and `Fetch.enable
  auth=…`, the two calls the stand-in writes arguments for, none a
  credential), `trace-lacks=` the methods that must not.

Every line a `verb=session` case's session writes is held to the
session wire contract, `contracts/webprobe-session-1.schema.json`
`#/$defs/out`, and its `hello` must name the schema's title as
`protocol` and its `#/$defs/capability_known` list as `capabilities`.
Beside the vet suite, the harness lists `wire/` cases: each stream of
`session/` and of the drive suite's `tests/fixtures/session/` against
the `contract.txt` beside it (`#/$defs/in`, `valid` or
`invalid=<lines> refused=violation|invalid`), and the outbound corpus
`tests/fixtures/session-contract/` (`out.ndjson`, which carries every
event type the schema names, and `out-refused.ndjson`, which it must
refuse, each line at the instance path and keyword its row of
`out-refused.txt` names). A row's `refused=` is held to the exit the
stream's own case expects: `violation` exactly when every case running
the stream exits 6 (this suite's `session/expect.txt`, and the drive
suite's `mode=session doc=<stem>` rows). `wire/validator/fail-closed`
holds the harness's own validator to failing closed: a schema with a
fault anywhere, even where no value would lead the judge, is refused
when it is loaded. A contract failure names the instance path and the
keyword, never a value. The harness reads the drive suite's streams
from `--session-suite` (default `tests/fixtures/session`), its exits
from `--session-expect` (default `tests/fixtures/drive/expect.txt`) and
the corpus from `--session-corpus` (default
`tests/fixtures/session-contract`).

The `jar/` category holds jar documents the schema must accept (`saved`,
`old` from before `saved_at`, `inline` and `loaded`, the shapes the
usage documents and the compatibility corpus show) and refuse
(`expect=valid|invalid`); the harness reads the schema from
`--contracts` (default `contracts/`).

A `verb=run` case names the binary its run resolves. The stand-ins in
`run/bin/` (`chrome`, `lightpanda`) answer only from inside a
`webprobe.slice` grant scope; `serve` accepts one loopback connection.

- `full=<shape>` and `light=<shape>` give the class's override:
  `stub` (the stand-in), `cdpstub` (this suite's own binary re-executed
  as a CDP-speaking stand-in: a websocket server on loopback answering
  `Browser.getVersion`, chromium-named in `DevToolsActivePort` or
  served on the port it was given, used by every case whose run
  launches), `broken` (resolves, then fails to launch),
  `relative`, `missing`, `noexec` (a copy
  without execute bits), `directory`, `link-into-playwright` (a
  symlink whose target lies in `PLAYWRIGHT_BROWSERS_PATH`),
  `in-xdg-cache` (a copy in `$XDG_CACHE_HOME/ms-playwright`),
  `aliased-home-cache` (`~/.cache` is a symlink to a cache elsewhere
  and the override names that cache's `ms-playwright` by its real
  path), or `path-only` (no override; the stand-in is reachable on
  `PATH` alone). `via=flag|env` passes it as `--browser-path` /
  `--light-binary` or as `WEBPROBE_BROWSER_PATH` /
  `WEBPROBE_LIGHT_BINARY` (the default); `env-also=KEY:missing` adds
  an environment override naming no file beside the flag.
- `install=chromium|lightpanda` builds a managed install of the
  stand-in under a scratch `WEBPROBE_BROWSERS_HOME`, with `current`
  pointing at it and an `INSTALL_INFO` recording its sha256 and a local
  artifact; `cdp=yes` installs the CDP stand-in as the binary, for a
  case whose run launches the managed install;
  `install-root=default` puts it under `HOME` without naming
  the root; `artifact=pinned-foreign` records the newest artifact the
  committed manifest pins for the host (its sha256 and size, at that
  version) fetched from another URL, as an installer other than
  webprobe would; `tamper=yes` alters the binary afterwards;
  `hold-inuse=yes` holds the version's in-use lock exclusively for the
  run, as a prune would.
- `relmap=<shape>` puts a stand-in relmap in the case's scratch,
  named by `RELMAP_BIN`, that records its arguments and the library on
  its stdin and answers the chromium and lightpanda requests as the
  serving relmap does: `served` serves the CDP stand-in as the
  committed manifest's pin for the host, with a hold file in the
  scratch (`served-class=light` makes the light class's the expected
  binary); `served-path` is the same, found on `PATH` with no
  `RELMAP_BIN`; `refused` exits 3 with a digest mismatch; `malformed`
  exits 2; `foreign` serves a download no pin names; `tampered` records
  another sha256 than the binary's; `bin-empty` and `bin-missing` set
  `RELMAP_BIN` empty or to no file. `relmap-called=yes` requires that it
  was asked `tools path --json --library - webprobe-browsers.<tool>`
  with the carried library on stdin, `relmap-called=no` that it never
  was; `hold-served=yes` holds the served entry's hold file
  exclusively for the run, as relmap's `store gc` would.
- `source=override|served|managed|none` is what `run.json`'s `browser` names
  (`none`: null); for a resolved binary its `path` must be the
  binary's realpath and its `sha256` the binary's.
  `launched=yes|no` requires a witnessed launch whose cgroup is the
  run's grant scope, or none. `inuse=free` requires the version's
  `<version>.inuse.lock` beside its directory (for a served build, the
  entry's hold file), named in `run.json` and free once the run is over; `inuse=none` requires that none was
  taken. `min-ms=` is a lower bound on the run's duration.
  `stderr-also=` is a second substring stderr must hold.
- Client-certificate options need `install=chromium`:
  `hold-mtls=yes` holds the version's `mtls.lock` exclusively for the
  run; `pre-policy=file|symlink` leaves a regular file, or a symlink to
  an empty directory, where the version's `policy-runs/` goes (a path
  that already exists, never a permission, so the refusal holds under
  uid 0). `user=nobody` runs the binary as uid and gid 65534 through
  `setpriv`, from a copy in the case's scratch, with the scratch handed
  to that account. `policy=clean` requires no `policy-runs/` left
  behind (or the standing path unchanged and nothing written through
  it) and the `mtls.lock` present and free once the run is over;
  `policy=held` is the same for a case that holds the lock itself.

`run/` holds these cases: a run whose binary resolves leases, launches
it once under its grant, drives it over CDP against the stand-in (a
websocket connect proven by `Browser.getVersion`) and stops with exit 4
`provider-unreachable`, the document's
first step being a provider call no transport answers, for
each class and each source; one that resolves but fails its launch
exits 4 `backend-launch-failed` with the grant released; an override wins over the environment, over
a served build and over a managed install, and an invalid override is
refused rather than replaced by the managed one; with no override a
build relmap serves wins over the managed install, holds its hold file
for the run (a hold held exclusively exits 4 `browser-install-busy`
after the bounded wait), and relmap's refusal exits 4
`browser-served-refused`, its exit 2 an uncoded exit 4, a served
download no pin names or a binary that no longer hashes as relmap
recorded `browser-checksum-mismatch`, and an empty or missing
`RELMAP_BIN` `browser-served-refused`, none of them replaced by the
managed install; a served build presenting a client certificate is
refused `policy-write-refused`; a managed binary that no longer hashes as
recorded, or a local install outside an explicit install root, exits 4
`browser-checksum-mismatch`, while a record of a pinned artifact
resolves wherever it was fetched from; an in-use lock held exclusively exits 4
`browser-install-busy` after the bounded wait; no override and no
install exits 4 `browser-install-missing` or `lightpanda-missing`, as
does a lightpanda reachable only on `PATH`; a relative, missing,
non-executable or directory override exits 4 `browser-path-missing`
(full) or `lightpanda-missing` (light); an override resolving into a
shared cache exits 4 `browser-path-shared-cache`; none of these
leases. A full run presenting a client certificate realizes its
per-run policy before the queue: a held `mtls.lock` exits 4
`mtls-install-busy`; a path standing where its per-run policy
directory goes exits 4 `policy-write-refused`; a caller that is not
root exits 4 `policy-write-refused`, naming the kernel switch that
stands in the way; an override has no install to hold the policy and
is refused the same way; a root caller's run carries the per-run
policy into the browser's private mount namespace and leases; a light
run presenting one stays refused at vet. A refusal never leases, a queue timeout exits 4
`lease-timeout`, a bad `--lease-timeout` is usage, and a ledger that
is a file, a relative override or a log with a reused id stops the run
with exit 4 `ledger-unusable`, `ledger-override-invalid` or `id-reuse`, as a
budget share override that is not a percentage stops it with exit 4
`budget-override-invalid`. SIGINT and
SIGTERM while queued exit 130 and 143 with the ticket record gone and
its lock kept; while granted (held at the `queue granted` line, which
is written only once the grant and its scope stand) they exit 130 and
143 with the grant record deleted, its lock kept and its scope gone.

After a signal no staged file may remain in the suite copy and nothing
in the private temporary directory; the run directory, when the run
got far enough to create one, records the interrupted exit like any
other.

Every case runs with `WEBPROBE_LEDGER` pointing at its own scratch
ledger unless it sets `ledger=unset`, and a case fails if
`/run/webprobe` or `/tmp/webprobe` appears during it; so does the
suite. Every run directory is named by a canonical ULID, and `run.json`
carries the same id. `vet` consults no ledger: it mints its id from
kernel entropy and the clock, so a vet id must be absent from the
case's `issued-ids`, and whatever stood at the case's ledger path,
nothing included, must stand there byte for byte afterwards. A `run`
id is minted by the ledger and must be issued there exactly once; a
`run` whose ledger cannot mint exits 4 by name with no run directory.
Both mint refusals and the probe's unreadable input are witnessed
through the binary by `fault/` (below), not only at the crate seam.

Every run directory a case leaves must hold `events.ndjson`,
`result.json` and `run.json`, each opening with `schemaVersion` 1 (on
every ndjson line), and `run.json` must report the exit the process
returned. A vet's run directory also holds `run.lock`, its liveness
lock, held for the vet's lifetime and free once the process has
exited. A final `run.json` carries `finished_at_ms`, a wall-clock
time at or after the start its run id encodes. A case that leaves a run
directory also runs at `--format ndjson --level trace` and
`--format json --level trace`; the stream must equal `events.ndjson`
and `result.json` byte for byte. A case that pins its run directories,
its argv, its file-size limit, its fault injection, its signal or its
duration (`min-ms=`) runs once: that is its subject, and a rerun would
only repeat it.

`secrets/` is the suite for secrets named by reference (`secret
"<reference>" as=<name>`): the reference grammar at vet, a command
source held to the manifest, and — under the CDP stand-in, every source
a stand-in — the three sources answering. Each answering row names its
sentinel with `secret-absent=`: the value a source answered must reach
neither stream nor any file of the run's state tree, and the stand-in
programs answer only when asked exactly as the step promises (`op read
<reference>`, the key as one whole argument), so a value in argv would
end the run unresolved. The rows that fail name the reference and its
source kind: `secret-unresolved`, `secret-unreachable`,
`secret-timeout`. A cookie jar a document saves (`cookies save=`) is
written under the document root, outside the run tree, and is not among
these cases.

`secrets/` is the suite for secrets named by reference. Every stand-in
appends the line it was asked to `hits.log`, and `file-has=` requires
that line. Its repair cases: a source that writes its failure on
standard output and exits 1 (`secret-unresolved`, the text bound as
nothing and found in no stream, record or file), answers on two lines,
with padding or with a control character (`secret-malformed`), a source
that hangs and leaves a process holding its output for 150 s, one that
has started a child ignoring SIGTERM (each `secret-timeout` with
`max-ms=20000`), a source that exits at once and leaves a process
holding its output for 25 s (`secret-unresolved`, `max-ms=20000`: the
step ends the holder and reads nothing), a name declared twice and a key
beginning with `-` (each refused at vet). The step's end is its own:
`leaver`, `leaver-pipe` and `leaver-session` answer and leave a
child (in the group, holding the output, in a session of its own), and
`pid-gone=` reads the child gone from `/proc` once the run has ended;
`listener*` do the same with a listening server, which the session
suite's `leftover-*.ndjson` then ask for in a second command of the same
session and find refused. An answer binds only when it is whole: when
the step ends a process still holding the output, nothing is bound,
whatever the last line looks like. `torn`, `torn-fail` and `torn-late`
print the front of a line and leave a child to print the rest; `staged`
prints a whole first line and leaves the second to a child,
`staged-crlf` ends that first line with CRLF, `staged-three` prints two
of three lines — each is `secret-unresolved`, found in no stream, record
or file, and the record says the source exited before its answer was
whole. `leaver-pipe`, and the session suite's `leftover-pipe`, leave a
holder behind a complete answer and are refused the same way.
`whole-child` has a child it leaves print the whole answer and then
close the output, which binds.

`children/` is the suite of the signal mask. webprobe blocks SIGINT and
SIGTERM in its own threads, and a child that inherited that mask could
not act on either signal. Each stand-in reads its own `/proc/self/status`
and records the `SigBlk` it started with, then sends itself SIGINT,
SIGHUP and SIGTERM with a handler set and records whether each reached
it: `file-has=` takes several `REL~TEXT` comma-separated and requires
each. The paths a document can start: a secret's command source, a
provider's process, a `serve` command and an audit step's package runner
(`path=tool` puts stand-ins for `pnpm` and `node` first on PATH). On a
bound path the stand-in also records how long after its start the stop
signal reached it, and `file-at-most=REL~PREFIX~N` holds that number to
N. Not started by a document, so not a case: the browser and its version
probe, which go through the same launch. The tools the binary starts
before any grant exists are cases of the `run` suite instead
(`cert-tool-mask*` for the NSS tools that provision a client
certificate, `served-relmap-mask*` for the request to relmap): stand-ins
first on PATH, or the harness's stand-in relmap, record the `SigBlk`
they started with, and the row holds it at the default mask. A
`-inherited` row adds `blocked-mask=yes`: the harness starts the binary
with every signal blocked, as a wrapper of the caller's can leave it,
and the tools must still start clear.
`fetch/` is the suite of the file leg: `fetch "<url>" as=<name>`
streams a GET's body to `net/fetch-NNNN.body`, byte-exact. Every
answer is the stub server's (`fetch/server.py`), whose bodies are
built byte for byte in the server and written to the committed
`.golden` files from the same expressions; `run-file=` holds the
fetched file to its golden and the record to the file. The server
appends each request's method and path to `hits.log`, and
`file-has=` requires the line, so a case over a stub never asked
cannot pass. The cases cover every byte value, CR-LF and invalid
UTF-8, a zero-byte body, a body past the ceiling by its declared
length and as it streams (no partial file left), a short body, a
connection dropped mid-body, six statuses outside 2xx, and an
unreachable origin. `fetch-sentinel` sends a secret as a request
header and gets it back in a header and in the body: the file
holds it, no stream or record does (`record-lacks=`), and the
header printed is the secret's marker. `fetch-header-recorded`
is the positive control: the same header, bound to no secret, is
in the record as it arrived. The cases of the step's repair are
listed, with what each shows, in `expect.txt`: what a redirect may
carry, the step's bounds under `timeout-ms`, `run-ms` and a signal,
the declared length, and a body the connection alone delimits.

`coverage.txt` maps every plan refusal code to a fixture that shows
it. `via=<code>` marks a code that an earlier stage always reports
first. `retired=<date>` marks a code no document can produce today:
its plan guard stays armed, and the row must return to a fixture the
moment a capability is re-marked pending under light.

`accept/` is the compatibility corpus, and its one copy is
`schema-compat/`, not a directory here: the harness lays it into its
copy of this suite as the `accept` category, so a case is still named
`accept/NAME`, and the documents cannot drift from what the schema
ships beside the schema. Every document in it is accepted under the schema's current
version, and stays accepted for as long as that version stands; a
document that needs editing, or a row that stops expecting exit 0, is a
breaking schema change (`context.internal/reference/20_kdlith_integration.md`).
`contract/` holds lists the build's own tables must still equal, entry
for entry and in order: the plan's refusal-code spellings
(`plan-codes.txt`), each runtime code with its exit and whether a retry
may differ (`report-codes.txt`) and the exit table (`exit-codes.txt`).
They are the schema's compatibility contract, so a line edited other
than by appending one is a breaking change. The `mutate=` cases run the
same comparison against a list changed on purpose and pass only when
the comparison finds it, so the check is shown able to fail.

`publication/` checks the schema as a consumer takes it, through the
built binary and `kdlith` (the harness is given the tool the map
provides as `--kdlith`): `digest-agreement.txt` (`schema --digest`,
`hello.schema`, `capabilities.schema_digest`, `--version --json` and
the `kdlith sources` digest of `schema --out` all name one digest),
`repo-digest.txt` (the digest of the repository's `schema/`, the tree loam
pins, is `schema --digest`, so nothing else may be in it; its `mutate=`
case shows an extra file moves the digest), `out-files.txt`, `out-refusals.txt` (`--out` into a non-empty or
non-directory path is refused), `roundtrip.txt` (`kdlith vet` over a
document in an unrelated project, with `--source webprobe=DIR`) and
`compat-documents.txt` (every document of `schema-compat/` is listed
and stays accepted).

`wasi/library.txt` holds what each `vet/library` case shows when it is
run in process: the verdict, every refusal with its site and message,
and the host reads, one line per case. The cases themselves run through
the harness as the `library` category, and the same documents run twice
more against that file, by `tests/tools/webprobe-vet-cases`: natively
(`webprobe.vet-cases`) and on wasm32-wasip1 under Node's WASI
(`webprobe.vet-wasi-cases`), so the library's verdicts are the same on
both targets. The WASI run has no `canonicalize` (std does not offer it
there), so the runner supplies a filesystem that resolves a path
lexically; the corpus holds no symlink. A change to a case's verdict
rewrites its line, which is reviewed like any fixture.

`wasi/vet-corpus.txt` holds the same for the whole corpus: every row of
every manifest under `vet/`, and of `schema-compat/` as `accept`, vetted
in process as the binary would vet it (the document as `<stdin>`, the
row's root read from the header when it names one, `--set`, `--class`
and `--engine`, a fixed budget, and a mirror of the binary's provider
manifest check for containment). It runs natively
(`webprobe.vet-corpus`) and on wasm32-wasip1 under Node's WASI
(`webprobe.vet-wasi-corpus`, links followed by the runner, which preopens
the corpus as `/corpus` and `schema-compat` as `/compat`), and both must
reproduce it.

Only the (exit, codes) of a row is tied to the binary: it must equal
what the row's `expect.txt` line says the binary returns, and a `run`
row the binary got past vet (any exit but 2, and an exit 6 whose
`stderr=` shows the document was read) must be accepted by the library.
The messages in the golden are the library's own, and the mirror's for
a provider manifest. The `library` category's rows are compared with the
library manifest's own exit and codes, since no binary runs them.

A row the library cannot stand in for is `NAME ELIDED reason` in the
golden and is counted, never skipped silently: usage errors (exit 6)
that show no vet, signals, injected faults, persistence and ledger
failures, rows that are not documents (`contract`, `jar`, `publication`,
`session`), a document that is not UTF-8, and a header root the binary
refuses. 107 of the 781 rows are elided. One divergence is per target:
`accept/serve-command` turns on an execute bit, which WASI's `std`
cannot read, so there the library refuses `serve command=` as
`serve-command-missing`; the golden holds the native observation and the
WASI run must show that refusal (105 skipped rows there, 574 compared).
`refusals/serve-command-missing` asks for the bit too but refuses on both
targets, so it is compared as agreeing. The golden is written by running the runner without
`--expect`; a change to a row's verdict rewrites its line, which is
reviewed like any fixture.

`accept/recipes/` mirrors the six recipe fragments the context module
ships (`context/profiles/testing/packages/recipes/`, mirrored so the
vet suite proves every shipped recipe still accepts), and
`accept/audit/` mirrors the audit package's battery document the same
way; `accept/work_tests/` and `accept/scraping/` mirror the pattern
fragments and pattern documents the work_tests and scraping packages
ship, the same rule. A context document that changes in the module is
copied here in the same change.

`fault/` witnesses vet's own infrastructure refusals through the real
binary: the run id's mint (`ledger-entropy`, `ledger-clock`, both uncoded
exit 4) stops the run before the document is read, and the reservation
probe's `probe-unreadable` names the `/proc` file it could not read,
after a document that would otherwise vet clean. The entropy and clock
failures cannot be constructed from the filesystem, so the harness
faults them at the dynamic-link boundary (`fault=` above); the probe
failure is a real read failure inside a private mount namespace
(`probe-broken=` above).

Under `class light`, a step whose capability the light class has not had
verified is refused `capability-unverified-under-light`. No capability
is pending today — the cross-class locator comparison passed with zero
resolution differences on 2026-11-06, so role and label locators are
verified on light — so the code's coverage row is retired; the plan
guard stays armed for the next capability marked pending.

The `reserve` refusals compare the declared values against the lease
crate's class defaults (light 64 MiB / 300 mc, full 640 MiB / 1250 mc,
measured 2026-11-04 from leased runs) and the host budget from one
fenced probe, so `reserve-under.kdl` (class light, 63 MiB under the
64 MiB light default) is decided by the default alone, and
`reserve-exceeds.kdl`
declares 1000000000 MiB, above any budget this side of a petabyte of
RAM; both stay host-independent.

`prune/` is the suite for `webprobe prune` and `webprobe runs pin`,
run by the same tool after the vet and report suites; its options are
listed at the head of `prune/expect.txt`. Each case seeds a runs root
under its own `XDG_STATE_HOME` and lays out its own ledger, in which a
seeded run is proved dead (a free grant lock), live (a grant the harness
holds for the whole run) or unknown (no lock file at all). A vet run
holds no grant, so its liveness is its own `run.lock`: the vet kinds
seed a finished vet (a free `run.lock` beside the final `run.json`),
a live vet (a `run.lock` the harness holds for the whole run) and an
interrupted one (a free lock but no verdict, which stays refused), and
`pre=vet:` runs a real `webprobe vet` whose run directory the case then
plans over. The binary
runs once, at `--format ndjson` unless the case asks for text, and the
plan's tiers are read from the verdict's `entries` and `pinned` lists.
Afterwards exactly the seeds a case names as gone are gone; everything
else in the runs root, and everything outside it, must stand byte for
byte, and no staged pin copy or temporary file may be left. A failing
delete is constructed with an immutable child (`chattr +i`), which
stops a delete even as root. The suite fails when no passing case shows
one of `run-live`, `tier-fresh`, `tier-recent-failure`,
`tier-unrecorded`, `pin-exists`, `reclaimable` or `pinned`.

`report/` is the fixture suite for the report crate's exit computation.
No verb reaches exits 1, 3 and 5 until documents run, so each case is
an outcome script replayed by `tests/tools/webprobe-report-replay`, a
test tool that never ships: it builds one run from the script, computes
its verdict with the same functions the binary uses, and exits with
the verdict's code. A script holds one entry per line:

```
step <status> <check|-> [<code>] [cell=N] [cause=C] [ms=N] [as=NAME] [path=P]
elision duration-wait <ms> reason=R     # declared on the step above
elision optional-miss <code>
elision eval [init-script] reason=R
cell run|bail|infra <key=value>...      # cells are numbered from 0
limit <limitation> | limit each-truncated <items> | limit append-truncated <items>
usage | refused | infra <code> | interrupted <code> | leak <hits>
note <kind> <text...>                   # flow queue lease class net locator console cdp driver
progress queue position <n> [ahead=L/P/C,...] [budget=B]   # `_` in B is a space
progress queue backfilled <by> <count> | progress queue granted <id> <ms>
progress queue refused <code> <message...> | progress queue timeout <ms>
progress lease granted|released|revoked <id>
queued <ms> granted|refused|timeout     # the summary's queue time and outcome
secret <name> <source> <value>          # capture param let provider env
taint <name> <derived>                  # a value interpolated from <name>
artifact <name> <text...>               # a text artifact in the run directory
artifact-bytes <name> <count>           # a text artifact of <count> filler bytes
cache-key version=V document=H schema=S browser=CLASS/ENGINE/VERSION/VARIANT|none
    [set=NAME=VALUE] [host-file=PATH:SHA256] [withhold=FACT]
```

`cache-key` derives the memoisation key through the report crate and
the replay prints `cache_key <key|null>`; a case's `cache_key=` option
pins it (`null` where a `withhold=` fact, or an unknown browser,
withholds it). A case's `retryable=true|false` option pins the
`retryable` line every replay prints, the verdict's flag.
`FACT` is `secret-set`, `env-or-provider`, `browser-override`,
`host-map`, `profile-reuse` or `not-clean`.

Step options `node=`, `label=`, `value=`, `expected=OP:VALUE[:TOL]`,
`show=` and `report=yes` set the record's presentation fields; they
never change the verdict. Beside its verdict printout, the replay's run
directory receives the three record files a real run leaves
(`events.ndjson` and `result.json` through the report crate's own
trace-level recorder, and a final `run.json`), so a replayed run can be
compared by `webprobe diff` like a captured one.

A status is `ok`, `FAIL`, `warn`, `error` or `not-run`; a not-run
`cause` is `branch`, `aborted-page` or `bail`. Besides the verdict, the
replay prints the summary counters: `sites`, `not-run` by cause,
`duration waits: N (Σ ms)`, `optional misses: N`, `eval uses: N
(init-script M)`, `matrix cells skipped: N of M`, the declared `limits`,
one `elision` line per declared elision, one `cell` line per cell with
its per-cell vacuity, and `suspect-zero-duration` for each flagged
record.

A script whose records contradict themselves (a bail skip with no
earlier failure, an infra skip without an infrastructure failure, an
optional miss on a step that missed nothing, a step code of the wrong
class) is refused: the replay prints no verdict, persists nothing,
names the contradiction on stderr and exits 125.

A script that binds a secret exercises the funnel's contract: every
event is redacted (a secret's whole value renders `«secret:<name>»`,
an occurrence inside a longer string `«redacted»`; the literal,
URL-encoded and base64 forms are scrubbed), the run declares the
`binary-artifacts-unscanned` limitation, and the replay scans every
persisted text artifact after the run. A hit is withheld — moved into
`quarantine/quarantined-N`, absent at its own name, not printed — and
the run fails 1, or exits 3 beside an error with the hit still listed.
A redaction or scan step that cannot run is `redaction-failed`: infra,
never a pass-through.

The sets are `precedence/` (every exit row and every ordered pair of
the eight condition classes), `absent-target/`, `example-c/`,
`vacuity/`, `elisions/`, `cells/`, `levels/`, `redaction/`,
`persistence/`, `queue/`, `captures/` and `diff/`. Their `expect.txt` rows read
`case exit cause [options]`, where `cause` is the code behind the
winning condition or `-`. Options `sites=`, `not-run=`, `waits=`,
`optional=`, `eval=`, `skipped=` and `limits=` must equal the text
after that summary line's label; `stdout=` is a substring; `suspect=`
lists the flagged event numbers or `-`; a case expecting 125 names its
`stderr=` reason. In `elisions/` every `with-<class>` case has a
`without-<class>` partner with the same exit and cause, and every
elision class has such a pair. Every
exit is transcribed by hand from the precedence order
`6 > 2 > 130/143 > 4 > 3 > 1 > 5 > 0` and never taken from a run.
Precedence rows carry `row=<code>` or `pair=<higher>><lower>`.

Each `levels/` script is replayed at all sixteen `--format` ×
`--level` combinations through the report crate's emitter. The exit
must be the same at every combination, and the event kinds each level
writes must equal the level table, transcribed by hand into the
harness:

| level | adds |
|---|---|
| `quiet` | the verdict; FAIL and error steps |
| `steps` | reporting steps (checks, captures, warns, elided or `report=yes` steps); `flow`, `queue`, `lease`, `class` |
| `trace` | every other step; `net`, `locator` |
| `debug` | `console`, `cdp`, `driver` |

The `json` document carries no `queue` or `lease` events, and the text
encoding writes them to stderr only. The `agent` encoding keeps stdout
to one compact line per step (path, label, verdict, duration; a FAIL
or error appends its code, actual and expected operands and artifact
paths inline) followed by one summary JSON object carrying the exit,
the counts, one entry per failing step, the durations and the artifact
paths; every note and progress line goes to stderr. A `progress` line is the
structured queue or lease payload: in `ndjson` its object carries
`type`, `event` and exactly the fields the line gives (`position`,
`ahead_of[{label, purpose, class}]` and `budget`, null unless the budget
blocks; `by` and `count`; `id` and `queued_ms`; `code` and `message`;
`waited_ms`; or `id`), and its text line opens with `<kind> <event>`
and ends in `; budget <line>` exactly when a budget is given. The json
summary carries `queued_ms` and `queue_outcome` at every level.

In `queue/`, a refused or timed-out queue must sit beside an
infrastructure condition (a timeout beside `lease-timeout`) and a grant
never beside `lease-timeout`; a script that breaks this is refused
with 125. The replay prints `queue <outcome> queued_ms=<n>`. A capture's text line follows its
`show=`, while its `ndjson` record keeps the value and `show`. A script
must exercise every grade in the table.

In `diff/`, each case replays its two operand scripts (`a=` and `b=`,
the latter defaulting to `a=`) into run directories through the replay
tool, then runs the real binary's `webprobe diff` over both trees and
judges its exit and stdout needles. The cases cover the same pair (exit
0), a verdict change with operand deltas (exit 1), missing and extra
steps (exit 1), an elision-count delta (exit 1), a corrupted
`result.json` and a removed `run.json` (exit 2), an operand naming no
run (exit 2) and a single operand (usage, exit 6). `mark=seq,tally`
rewrites b's `result.json` as a run whose secret equalled those figures
leaves it (every step's `seq`, the `steps` count and the
`duration_wait_ms` tally become the redaction marker), and
`format=json` asks for the json encoding: the diff reads a marked
figure as unknown, reports no delta for it and prints `null` for it.

A `step` line also takes the capture options `type=` (the capture's
kind), `bytes=`, `media=`, `inline=` (the redacted inline value),
`saved=REL:SHA` (a saved file and its digest), `truncated=yes` (the
preview was cut), `withheld=yes` (the leak scan deleted the file) and
`secret=yes`. The replay writes the run's `captures.ndjson` and prints
one `capture <name> kind=… step=… seq=… rel=… sha256=… bytes=…
media=… inline=… secret=…` line per manifest element, which the
`captures/` rows judge with `stdout=` needles. In `diff/`, the
`capture-digest-a` and `capture-digest-b` operands differ only in a
saved capture's sha256: the diff prints `capture sha256 A -> B` and
exits 1.

Each `redaction/` script is replayed once for its verdict record and
then at all sixteen `--format` × `--level` combinations. The oracle is
the script's own `secret` lines: the harness computes each value's
literal, URL-encoded and base64 forms with its own encoders and scans
stdout, stderr and every file the run left under its scratch (the
quarantine directory excepted) for them; any hit fails the case. A
script must use a secret form outside its declaration, or the scan
would prove nothing. A JSON file (`.json`, `.ndjson`) is read as JSON:
a form is looked for in keys and strings by substring and in a number
only as its whole literal, and a file that does not parse, or holds a
key twice, fails the case. The `secret` and `secret-absent=` checks of `run` and
`session` cases scan the run tree the same way. `quarantined=N` gives how many planted artifacts
the run must withhold: each must exist as `quarantined-N`, be absent
at its own name, and be listed but not named on stdout. A case
expecting 4 is a redaction failure: the replay prints nothing, persists
no run directory and names `redaction-failed` on stderr, at every
combination.

Each `persistence/` script declares an artifact the replay writes
into a real run directory under the case's scratch. `fsize=` caps the
replay's file size as for vet cases, so the write fails; a declared
artifact absent after the writes is `persistence-failed`, which
outranks a FAIL, a pass and vacuity. `tree-present=` and
`tree-absent=` name run-directory paths that must, or must not, be
files afterwards; each failing case has a control that writes the same
artifact without the limit.

`report/reachability.txt` gives every exit row and every pair exactly
one state: `binary` with the vet case or drive case (or both) that
proves it through `webprobe` — the drive cases are the real-browser
suite's `witness=` rows, checked against `drive/expect.txt` — `report`
with the work that will prove it through the
binary, or `declared-unconstructible` with the reason the two
conditions cannot meet in one real run.

Run both suites from the repository root, giving the built binaries:

```sh
cargo build -p webprobe -p webprobe-report-replay
cargo run -p webprobe-fixtures -- \
  --binary "${CARGO_TARGET_DIR:-target}/debug/webprobe" \
  --replay "${CARGO_TARGET_DIR:-target}/debug/webprobe-report-replay"
```

Cases named after the options run alone, each as its verdict line spells
it (`run/managed-full`, `report/cells/empty-cell.outcome`), or `prune`
for the whole prune and pin suite, whose witnessed tiers are judged
only over all of its cases; a name no suite holds refuses the run with
exit 2. The checks that read only the manifests (the census, the
refusal-code coverage, the reachability ledger) run whatever is named.
`--list` prints every case as relmap-cases records (protocol 1) and runs
none: `relmap test` reads it to hand the cases out in batches that run
side by side (`map/run.kdl`, suite `webprobe.fixtures`).

The run fails in any of these cases:

- a case's exit code, code set or cause differs from its expectation;
- the selection holds zero cases, or a report set holds none;
- a refusal code has no fixture;
- a document or outcome script is listed in no `expect.txt`;
- a reachability row or pair is missing, listed twice or unclassified,
  or disagrees with its precedence case or vet case;
- an Example C variant expects exit 0;
- a case that skips a matrix cell expects exit 0 or 5;
- an elision pair disagrees, a `with-` case has no partner, or an
  elision class has no pair;
- a levels script's exit moves between combinations, a level's event
  kinds differ from the table, or the script leaves a grade unshown;
- a redaction script leaks a secret form into any output or scratch
  file at any combination, binds no secret, never uses one, or a
  planted artifact is not withheld as declared;
- a run directory lacks a record file, a record lacks `schemaVersion`
  1, `run.json` reports another exit, or a trace stream differs from
  its record file;
- a witnessed pair is not `binary` with its witness case;
- a run leaves files behind.

Each case runs in its own scratch directory, with an empty environment
and no network or browser.

`lease/` belongs to `tests/tools/webprobe-lease-fixtures`, a test tool
that links the lease crate directly, so the `webprobe` binary carries no
test mode. Run it from the repository root with `run` (add `--keep` to
keep the scratch directory). Every ledger it touches lives in a fresh
scratch directory under the system temporary directory, whether passed
as an explicit root or as `WEBPROBE_LEDGER` to a child process; the
default roots `/run/webprobe` and `/tmp/webprobe` are injected through
the location chain's candidates and are never created, and the run
fails if either appears.

The suite covers the location chain (override validity, the default
chain, no fall-through after an existing but unusable root, network
refusal through the filesystem-probe seam, both default-root
stand-ins unusable, the real `statfs` on a local
directory and `/dev/shm`, CWD independence, and, under uid 0, an
unwritable root and the shared-root fallback as uid 65534); liveness
across two real processes (a live holder, death by SIGKILL and by
exit, an ancient live record against a fresh dead one, a record without
a lock); fence exclusion; the opt-in `WEBPROBE_FENCESTATS` timing,
whose lines are printed as execution evidence; the id minter
(monotonic ULIDs across concurrent processes, same-millisecond
successors, a clock stepping back, refusal past the last id of a
millisecond, `id-reuse` from a duplicated log, and one claim per
pre-minted id); the ledger-free mint (canonical text, a timestamp
inside the call, 10,000 distinct ids in one process, and no ledger or
working-directory entry created by a child that mints with
`WEBPROBE_LEDGER` set); and the versioned records (`records/`: one file per
manifest row, parsed or refused with the named code and never
rewritten, plus store/load round-trips through the ledger).

`lease/probe/` drives the host probe. `base/` is a `/proc`-shaped tree
and a cgroup-v2-shaped tree; each manifest row in `expect.txt` copies
it, lays `cases/<case>/` over it, removes any `remove=` path, and
probes once under a scratch ledger's fence. An `ok` row lists the
hand-computed host, effective and budget totals, `MemAvailable`, both
pressure readings and the cgroup count; every other row must refuse
with `probe-unreadable` naming its `file=`, and the fenced body must
not run. Three relations ride along: saturating CPU pressure changes
only the reported reading, never an admission input; one fenced round
from a second process takes exactly one probe (one fencestats line,
also when the probe refuses); and one probe of the live host is checked
against an independent `MemTotal` read and `sched_getaffinity`, and its
values are printed. `budget.txt` drives the budget share overrides: each
row probes `base/` in a child whose environment holds only the row's
`WEBPROBE_BUDGET_CPU_PERCENT` and `WEBPROBE_BUDGET_MEMORY_PERCENT`, and
either lists the budget and shares or refuses `budget-override-invalid`
naming the variable with no fenced body run (0, 101, empty, a sign, a
fraction, a percent sign, a word, a number past u64).

`lease/admit/` drives admission. Each row of `expect.txt` copies
`lease/probe/base`, adjusts it (`MemAvailable`, memory pressure, the
parent cgroup's `cpu.stat`, a grant scope's `memory.peak`, or on a
kernel without it `memory.current` and `memory.stat`), seeds a
scratch ledger with live, dead or lockless grants and a CPU history,
and runs one admission round at a fixed clock. The outcome is one of
admit, wait or `request-will-not-fit`, or a named refusal for an
unreadable input; a wait row lists its causes and the budget line. The
RAM share, CPU share, `MemAvailable` guard and memory-pressure guard
are each witnessed just under, at and just over their threshold, as
are the 90% and 80% hysteresis marks, the 3 s settle window and the
2 s history staleness; the census fails unless every outcome and
every wait cause has a row. A fresh history must be left
byte-identical and a sampled one must gain exactly the round's entry.
`ewma.txt` checks the smoothing step against hand-computed values.

`lease/learn/` drives reservations and learned peaks. Each row of
`expect.txt` copies `lease/probe/base`, plants a learned record for one
fixed key (absent, a valid record with a given run count, a file from
`files/`, a symlink, a directory, a FIFO or an oversized file), and
resolves the reservation in one fenced round. The class default holds
under 3 runs; from 3 runs the learned peaks apply, clamped to memory in
[0.5 x default, min(1.5 x learned, budget)] and CPU in [default,
budget], each bound witnessed just under, at and just over; a declared
`reserve` wins field by field, and one below the default refuses
`under-reserve`. A record that cannot be read or does not validate is
reported with its code and ignored: the default applies, the file is
left as found, and a release over it keeps the sample out. `fold.txt`
folds samples at release (EWMA, alpha 0.5, rounded up) and checks the
stored record and the reservation it then resolves to. A second process
proves the release write runs under the fence, and a flat root names
the file with the writer's uid.

`lease/queue/` drives the queue. A lease request ends in exactly one of
granted, queued, refused (named) or timeout; the suite reaches all four
through the one entry point, checks the progress events each emits,
and requires the list of outcomes that proceed without a grant to be
empty. Each row of `backfill.txt` seeds live grants with deadlines,
queues a head and requests a later candidate: the candidate may go
first only when it fits now and either ends by the head's shadow time
or fits beside the head at it, and never once the head has been
bypassed 3 times in a row; the row checks the stored bypass count and
the `backfilled` event the head's next round emits. Real child
processes witness ticket order across processes, a SIGKILLed waiter's
ticket reclaimed on the next round with its lock file kept, and a wait
that expires ending `lease-timeout` with exit 4. Position events are
emitted only when the position, the waiters ahead or the budget cause
change; the cadence is 250 ms, 2 s after 8 unchanged rounds, and 1 s
for a holder.

`lease/cgroup/` drives enforcement. Each row of `walk.txt` builds a
synthetic cgroup-v2 tree and checks which cgroup the delegation walk
selects: the nearest one from the process's own cgroup up with `cpu`
and `memory`, type `domain`, a writable `cgroup.subtree_control` and no
processes of its own (the root exempt from the last terms), or
`cgroup-delegation-missing` with the remedy, or `probe-unreadable`
naming the file. A read-only row is elided under uid 0, which writes
through mode bits. Each row of `slice.txt` pre-creates `webprobe.slice`
with given limits and checks that limits matching the budget are reused,
that any others are rewritten, and that a slice removed or altered after
creation refuses `cgroup-delegation-missing`. The live cases run on this
host's real hierarchy with stand-in children only: the walk passes over
the suite's own busy cgroup; the slice is created or reused with the
budget as its limits and survives a transient `systemd-run --user
--scope` unit started beside it; a grant's scope carries its limits and
its path in the grant record; release ends the scope's child by SIGTERM,
reads its peak, deletes the record and removes the scope; a child that
ignores SIGTERM is killed through `cgroup.kill` after the 5 s grace while
a peer grant's child lives; an existing scope directory is never adopted;
and a child process whose scope reaches 1.5x its 4 MiB reservation exits
4 `over-reservation-kill` naming the peak and the reservation, while a
peer grant's child lives. Every child is started through the lease
crate's `launch`, which takes a grant: a grant without a scope refuses
`launch-failed`, and a stand-in launched with one reads its own cgroup
as the scope before its program does anything else, and its pid is the
only one in the scope's `cgroup.procs`. The live cases remove every
cgroup they created and no other.

The liveness cases also cover the read-only probe: across one fence
hold, a held lock reads `live`, a free one `dead`, and a missing lock,
an invalid id and a lock whose open fails (a symlinked lock, `ELOOP`)
read `unknown`, which is never free; the probe creates, reaps and writes
nothing.

The no-namespace scan reads every Rust source under `pkg/rs` and
`tools/webprobe`, comments and literals included, and fails on any
`unshare`, `setns`, `CLONE_NEWNS` or `MS_BIND` word or `mount(` call:
the product never creates or enters a namespace, and never mounts.

`lease/structural/` holds the structural contracts' meta-fixtures. The
never-unlink scan requires every file deletion in the lease crate to sit
in one site that refuses the fence and every `.lock` path first, every
cgroup removal to be an `rmdir` in one site that refuses anything but a
grant scope under `webprobe.slice`, and finds no rename anywhere; the fence scan requires every `Fence` method, every
closure passed to `fence`, `fence_within` or `fence_probed`, and every crate function
they reach to do file I/O only (no sleep, wait, kill, spawn or network,
no blocking flock, mutex or join, no re-entering the fence). The
grant-seam scan requires one `Grant` with private fields and no
`Clone`, `Copy` or `Default`, built only by a crate-private
`Grant::new` called once, in the file of the one public `request`; one
public `launch` taking `&Grant`, public as written `pub`, which `pub(crate)`
is not; at most one public `launch_tool`, naming no `Grant` in its
signature or its body, for the tools that run before any grant exists;
and every process start in the sources the binary links inside that
`launch` or that `launch_tool`. The scan reads every crate the root
`Cargo.toml` lists: the binary and every workspace crate its normal
dependencies reach, where a start outside the two fails the scan, and
the rest — the fixture harnesses, the maintenance tool and every build
script — where a start through the standard library's `Command` is
counted in the census line instead. A start is read by what it does,
not by how it is imported: the process `Command` and its `CommandExt`
under any `use` shape (a plain path, a rename, a module's alias, a glob,
a path beginning with `::`, and a re-exported module, followed to any
depth: `crate::proc::Command` where any file of the crate holds `pub use
std::process as proc`, a re-export made inside a module, a re-export of
that re-export in another module, and an alias of the crate itself,
`extern crate self as me` and then `me::proc::Command`; the table of
re-exports is the crate's and not the module's, so a name re-exported in
one module is read as re-exported in all, and a re-export of the type
itself is followed only where it is written `pub`), a `.spawn(..)` that
takes no closure, the `CommandExt` hook `pre_exec`, and the libc and
raw-syscall starts, which fail the scan in every crate of the workspace.
Refused as whole words, each a function of the libc crate in the lock
(0.2.191) on Linux: `fork`, `forkpty`, `vfork`, `posix_spawn`,
`posix_spawnp`, `execv`, `execve`, `execveat`, `execvp`, `execvpe`, `execl`,
`execlp`, `execle`, `fexecve`; and the flag `CLONE_INTO_CGROUP`. Refused
wherever read — called as a free function, qualified,
`subprocess::Popen::new(..)`, or taken as a value, `libc::system` without a
call: `system` and `syscall`, which that crate binds; `popen` and
`wordexp`, which it does not bind on Linux but a file may declare itself;
and `Popen`, the `subprocess` crate's constructor. `clone` is refused only
where its path runs through `libc`. The crate's own is no start: a method
of that name on a type the crate declares, when the crate declares that
method for that type, in an `impl` of it or of a trait for it — the
receiver is read from the `impl` the call sits in, a `let` in the call's
own scope, a parameter or a field, past `Box`, `Rc` and `Arc`, and a
receiver the scan cannot read is not the crate's own; the same method
called by its type's name, in the fully qualified `<S as Trait>::` form
or through `Self`, where a type alias is followed to what it names and
`Self` is the `impl`'s own type; and a free function of the crate's own
of that name. A method of that name on any other receiver, and an
associated call the crate declares no such method for, are refused. Not
refused, each for its reason: `clone3`, which the libc crate in the lock
binds only as the number `SYS_clone3` — a raw `clone3` is a `syscall(..)`
call, which is refused; and `daemon`, which that crate binds on no Linux
target in the lock. `launch_tool` is called
only from the two files pinned in the scan,
`tools/webprobe/src/browsers/realize.rs` and `served.rs`, each once with
the program alone; the lease crate may not export it under another
name, though a module of it may re-export it under its own; and any other
file that imports or calls it fails the scan. The
report code`launch-without-grant` is reachable only as the driver's refusal of a
grant that never attached a scope: it may be named in the code table,
the driver's error enum and launch, and the binary's mapping of it,
and nowhere else. Each file in `invalid/` opens with
`// expect-invalid: <scan>` and must fail that scan and only that one;
each file in `valid/` must pass the never-unlink and fence scans, or the
one scan its `// control: <scan>` header names. The files
end in `.rs.txt` so no toolchain compiles them.

The lease-code census reads every refusal spelling the lease crate's
`Error::code` returns and requires each to be an infra row of the
report code table or on the binary's uncoded list in
`tools/webprobe/src/lease.rs`, never both and never neither, so every
lease failure exits 4.

The release cases run holder children on this host's real hierarchy,
each with a scope and a stand-in child in it, through the binary's own
process boundary (`webprobe::guarded`, which `webprobe run` itself
goes through). A body that returns 0 with the grant held exits 0 and
the boundary releases it; a panic with a grant held exits 4 and
releases it; a SIGINT while the stand-in ignores SIGTERM exits 130
only after the 5 s grace, while the holder keeps taking the run lock,
and the fenced part of that release (from `WEBPROBE_FENCESTATS`) stays
under 500 ms, so the grace ran outside the fence. A grant held for
2.5 s with no holder call of its own sees at least two sampler rounds
at least 900 ms apart, and a grant whose record is taken from under it
fails the next round and exits 4 `lease-revoked`. Each case then
requires the record gone, the lock kept, the scope removed and the
stand-in dead. In the kill-reclaim case a holder is SIGKILLed with its
stand-in alive: the next admission round writes the `.revoked` marker,
deletes the record, kills and removes the scope through `cgroup.kill`
outside the fence, kills the stand-in, and adds a `revoked` object to
the dead run's `run.json` keeping its other keys, while a peer grant in
the same ledger keeps its record, scope and child. A second kill-reclaim
case uses a real browser as the stand-in: the holder runs the nightly
lightpanda (by its absolute path, `/mnt/devbox/bin/lightpanda`) as
`serve` on a free loopback port, the server's `/proc/<pid>/cgroup`
must name the grant's scope, and after the holder is SIGKILLed and the
next round reclaims it the server must be dead and its port closed. A
host without that binary elides the case by name. Two further cases
drive the managed chromium: a holder launches it headless (`--no-sandbox`
only at euid 0) through the lease's `launch`, waits for its
`DevToolsActivePort`, and is SIGKILLed, after which the reclaim kills
the browser with its scope; and a holder that launches it through the
driver, drives it over CDP, closes it whole (targets, websocket, child)
while the grant is held and then leaves through the normal-exit
boundary, whose fenced release stays under 500 ms. A missing managed
install is a loud failure, never an elision.

`drive/` is the real-browser work-test suite, run by
`tests/tools/webprobe-drive`. Unlike every suite above it drives real
browsers: both classes resolve their managed install through its
`current` symlink by default, and a missing browser — or a missing
`--binary webprobe` where a case needs the real binary — is a loud
suite failure, never a skip. (`--light` names an explicit light
override; nothing passes one by default, so the light leg runs the
managed build and its record is checked to name the managed source,
the verified identity and the light declaration.) Every browser
goes through the lease's `launch` under a real grant with a scope, and
`/usr/bin/pgrep` is the second instrument for the teardown checks. The
cases: a journey per class (connect proven by `Browser.getVersion`,
create a target, attach flattened, enable the domains, navigate to a
loopback-served page awaited on `Page.loadEventFired`, evaluate a
marker, every pid in the scope witnessed in the grant's cgroup, close
with the websocket close duration recorded — the light journey also
checks the serve port lies below the kernel's ephemeral window); a
SIGSTOPped full browser whose bounded close and whole-scope release
still end with an empty scope; a light browser killed while the
handshake stalls and one killed while a call waits, both failing
`backend-crashed` by name; and the retired nightly lightpanda
(`/mnt/devbox/bin/lightpanda`), an explicit override whose version
matches no verified revision, run through `webprobe run` to exit 3 at
its first navigation — an unreachable host the build either times out
on or refuses outright — with the conservative light set and its note
in `run.json`; any build newer than the manifest's pin serves. The
`serve-*` cases place a static server without a document: its journey,
an occupied port, a readiness bound of zero, and the ports a serve may
derive, each asked of a real chromium, which must refuse none. The exec cases run
whole documents
through the real binary against loopback pages; the `witness=` rows
are the exit-row census, one real-browser witness per reachable exit
row: a FAIL (1), a locator-zero error (3), a browser killed mid-drive
(`backend-crashed`), a launch that fails at the run's own hands
(`backend-launch-failed`), a queue that times out behind a blocker
grant (`lease-timeout`), a vacuous run (5), and SIGINT and SIGTERM
mid-drive, which end 130 and 143 with the grant released, the scope
gone and the browser dead. `over-reservation-kill` stays witnessed by
the lease suite's cgroup case: a page hogging memory is absorbed by
the scope's 1.25× `memory.high` throttle before the 1.5× bound is
ever reached. The `ax-cost` case records the chromium AX-tree
enablement cost. The capture rows judge the run tree's `captures/`
through these options: `gen-page=NAME:BYTES` (with `root=scratch`) has
the harness write a valid HTML page of that size into the scratch site,
so no large page is committed; `capture-files=REL,…` is the exact set of
saved files (empty for none), each of which must be declared in
`captures.ndjson` with its own sha256 and byte length;
`capture-min=REL:N`, `capture-has=REL~TEXT`, `capture-lacks=REL~TEXT`
and `capture-starts=REL~TEXT` judge a file's size and content (`%20`
stands for a space in `TEXT`); `capture-golden=REL~NAME` compares a file
byte for byte with `drive/golden/NAME`; `capture-manifest=NAME:saved|inline`
judges how the manifest lists a capture; `result-max=N` bounds
`result.json` and every step preview below 1 KiB; `download-meta=full|light`
judges the `download` artifacts' sha256, bytes, url and suggested name.
`browser-log=1` judges the browser's own output: `logs/browser.log`
exists and `run.json` `browser_log` declares it by path, the file's
sha256 and length, the bytes written and a `truncated` flag that agrees
with the cap in `policy.rs`; `browser-log-has=TEXT,…` (`%20` for a
space) names text the file must hold. On an `exec-crash` row it also
demands the crash's reason, on stderr and in `run.json`, quote the
log's last lines, and `secret=` checks both streams and every file of
the run tree for the bound secret's bytes. The crash-log rows put a
secret param in the goto of a page whose uncaught error names its
query, so lightpanda prints the secret and the log must carry it
redacted.
Run it from the repository root:

```sh
webprobe-drive --binary "${CARGO_TARGET_DIR:-target}/debug/webprobe"
```

`install/` is the fixture suite for `webprobe browsers install`,
`webprobe browsers list` and `webprobe browsers prune`, and for the
`doctor` verb and `webprobe relmap-library`, run by
`webprobe-install-fixtures`. Each row
of `expect.txt` names a case, its exit and its options; the file's
header lists them. A case runs the binary once in a scratch directory
with its own install root (`WEBPROBE_BROWSERS_HOME`), ledger
(`WEBPROBE_LEDGER`), `HOME`, `TMPDIR` and `XDG_DATA_HOME`, and nothing
else in its environment. Artifacts are built from the specs in
`archives/`: each spec lists zip members (`dir`, `file` with an octal
mode, `link` with its target) or one `raw` member for a bare
executable, with `@VERSION@` and `@PLATFORM@` filled in per entry. The
harness writes the zip archives itself, stored and uncompressed, so a
hostile member (an absolute name, `..`, an escaping symlink, a file
below a symlink) is exactly what the spec says. The case's local
manifest pins each artifact by its `file://` path, size and sha256 and
is passed with `--manifest-file`, which the binary accepts only
together with an explicit `WEBPROBE_BROWSERS_HOME` and only with
`file://` artifacts whose file name is the pinned one; the manifest
built into the binary is never replaced by it.

The cases cover a fresh install of each kind, the newest pin by
default, `--version` among pins only (an unknown version is usage and
names the available ones), an unsupported platform, a corrupt checksum,
a truncated and a missing artifact, absolute, `..`, escaping-symlink,
symlink-chain and write-through-symlink members, a build without its
executable or with an unknown branding, a version probe that fails or
names another version, a held `install.lock` (`browser-install-busy`
after the bounded wait), re-runs that re-verify or refuse an altered
binary or record, SIGTERM and SIGINT during the download (served
through a pipe the harness feeds, signalled once the first bytes are
on disk), a relative, `..` and shared-cache install root (under
`$XDG_CACHE_HOME/ms-playwright`, `$PLAYWRIGHT_BROWSERS_PATH`, or the
`~/.cache/ms-playwright` of a symlinked `~/.cache` reached through a
second alias), and listings that are empty, populated (an in-use lock
beside a version is not a version), or broken by a `current` naming no
installed version or a version without a record. The headless-shell
variant installs under its own `headless-shell/` kind only through
`--variant headless-shell` (a default install beside a shell pin never
selects it, and the shell install moves no other kind's `current`),
re-verifies and adopts an artifact like any kind, is pruned by name
with `--kind headless-shell`, and refuses `--variant` beside
`--lightpanda` or with an unknown value. Cases with
`artifact=` hand the binary an artifact with `--artifact` (an exact
copy, a short copy, a missing path, a symlink, a directory, or bytes no
pin names checked against the built-in manifest under the default
root) and point every manifest url at a path that does not exist, so a
passing adoption proves nothing was fetched; a refused artifact must
leave no install root at all, and `recorded-url=` checks that
`INSTALL_INFO` records the manifest pin's url.
Cases with `trust=` name an https download's trust store through
`SSL_CERT_FILE` or `SSL_CERT_DIR` under the built-in manifest: a missing
file or directory, or one holding no certificate, refuses the install
before the install root exists; a store holding `install/trust/root.crt`
(a public test certificate, no key) is taken and the download goes on
to its GET, which an https proxy on a closed loopback port fails before
anything is fetched; and a local manifest's install reads no store.
`relmap-library` compares the printed carried library with the
committed manifest: every recipe must be a manifest pin by url, sha256
and size, every pin a recipe, but the macOS chromium builds, which the
library must name as not served, so a manifest change that the
library does not follow fails it. Cases with `relmap=` give `doctor` a
stand-in relmap that writes nothing and refuses a request without
`--no-install`: a served build covers an absent managed install, an
installable one too, relmap's refusal fails `served:full` with
`browser-served-refused`, an override means relmap is not asked, and
a `RELMAP_BIN` naming no file fails the `relmap` check.
The version probe runs under a real grant from the case's ledger, so
the host needs a delegated cgroup v2 hierarchy; one case's stand-in
browser refuses to report a version unless it runs inside a
`webprobe.slice` grant scope.

The `browsers prune` cases seed versions through setup installs and
then plan or apply: a dry run that deletes nothing (and creates no
in-use lock), `--keep-last` deleting only the oldest recorded versions
under `--apply` with a logged `deleted` line, a selector-less apply that
deletes nothing but still logs its plan, a version whose in-use lock
the harness holds shared (`version-in-use`; it survives and its lock is
never unlinked), an in-use lock that cannot be opened, a version
without a record (`version-unrecorded`), `current`
(`version-current`), `--kind`, version and kind directories that are
symlinks out of the root or aliases inside it (the whole plan exits 4
with nothing deleted), a `current` that is dangling, escaping, not a
symlink or missing beside installed versions (exit 4), a delete that
fails on an immutable file (exit 4 after the log records
`delete-failed`), and a held `install.lock` (`browser-install-busy`).
Each ends with the whole scratch directory byte-identical to its state
before the run, apart from the versions it names as deleted and the
log, `install.lock` and in-use locks an apply may add; every prune log
must be whole ndjson. The run also fails when `version-current`,
`version-in-use` or `version-unrecorded` is witnessed by no passing
case.

Every case ends with no staging tree or temporary `current` link left,
nothing created under `XDG_DATA_HOME`, an empty `TMPDIR`, and no ticket
or grant record in the ledger. An installed version must carry an
`INSTALL_INFO` with exactly its sixteen fields, the pinned kind and
version, `variant` `full` and the Google policy path for chromium and
for the headless-shell kind `variant` `headless-shell` with the same
policy path (all null for lightpanda), a binary that hashes as recorded, and a probe
grant id issued by the case's ledger whose lock file stayed. The run
fails on zero selected cases, on an archive spec no case uses, and on
an install code (`browser-checksum-mismatch`,
`browser-install-unverifiable`, `browser-install-busy`,
`browser-path-shared-cache`, `browser-install-missing`,
`browser-served-refused`) no passing case witnesses. Run it from the repository root:

```sh
webprobe-install-fixtures --binary "${CARGO_TARGET_DIR:-target}/debug/webprobe"
```
