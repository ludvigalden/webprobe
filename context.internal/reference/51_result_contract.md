# Result contract for loam

The result records loam reads, changed once by W4, W4a and W5 together (`50_loam_prerequisites.md`); W6 uses its session parts. Line references are to the code as it stood when the contract was designed, before those items.

Rules that bind the whole contract:

- **R1 Additive.** `schemaVersion` stays `1` (`pkg/rs/report/src/tree.rs:12`). Nothing is renamed, removed or retyped, and no existing field changes meaning. `load.rs:177` `require` matches the version exactly, so a bump would make `diff` refuse every older run. Section 8 lists the two behaviour changes, which are new refusals and not field changes.
- **R2 Null means not measured.** A measured zero is `0`. A value webprobe did not or could not measure is `null`, never `0`.
- **R3 One funnel, before bytes.** Every new text-bearing field passes the secret funnel (`SecretVault::redact`, `secrets.rs:141`) before it is encoded, written, measured or hashed. No digest, length or preview is ever computed from pre-redaction bytes.
- **R4 Units are in the field names.** `_ms` is milliseconds (u64, monotonic clock), `_bytes` and `bytes` are octets, `_mib` is MiB (2^20), `millicores` is 1/1000 of a core, `_usec` is microseconds of CPU time. Digests are lowercase hex with no prefix (as today, `input.rs` `sha256`). The one exception is `cache_key`, a key spelled `sha256:<hex>`.

---

## 1. Capture artifacts (W4.1, W4a)

### 1.1 Where saving is allowed

New property `save` of type `optional<Bool>` (absent, `#true` or `#false`), on `text`, `html`, `value`, `attr`, `list`, `eval`, `title` and `url` (`schema/reads.kdl` `PageRead`, `ElementRead`, `AttrRead`, `ListRead`; `schema/escape.kdl` `Eval`).

- Absent: the document's `capture-storage` default decides (§2).
- `#true`: always saved.
- `#false`: never saved. The value stays inline, under the inline ceiling.

`cookies` is **not** saveable. Its `save` property already exists, as the jar file path (`reads.kdl:473`, `exec/mod.rs` `save_jar`). Cookie values belong in a jar under the declarer's root, not in a content-addressed blob. See "Plan corrections".

Vet refusals (plan crate, exit 2):

| Code | When |
|---|---|
| `capture-save-secret` | `save=#true` together with `secret=#true`. A secret capture is never saved, and `capture-storage` never saves one. |
| `capture-save-without-as` | `save=#true` on a read with no `as=`. The step binds nothing, so there is nothing to save. |

### 1.2 Artifact kind

`ArtifactKind::Html` (`record.rs:246`, produced by nothing) is replaced in place by `ArtifactKind::Capture`, spelled `"capture"`. `ALL` keeps 6 entries (`record.rs:254`). In the kebab-case assertion list (`record.rs:300`), `"html"` becomes `"capture"`. This is not a removal in practice, because no record ever carried `"html"`.

### 1.3 File naming

`captures/<NNNN>-<name>.<ext>` in the run tree.

- `NNNN` comes from a run-tree-wide capture-file counter: 1-based, zero-padded to 4 digits, wider past 9999. It follows the `shot-NNNN` and `http-NNNN` pattern (`exec/mod.rs:1220`, `:2895`). In a session, one counter spans every command.
- `<name>` is the `as=` name. It is a `VarName` (`template.rs:169`, lowercase words joined by hyphens), so it is always filename-safe.
- `captures` joins `SUBDIRS` (`tree.rs:17`), so the directory is created empty at tree creation like `shots/`.
- File mode is `0600`. The file is written to `<file>.partial`, flushed and renamed, as `RunTree::write` does.

### 1.4 Canonical encoding, extension and media type

Every capture value has one canonical encoding. These are the bytes a saved file holds, and they are what `bytes` measures whether the value is saved or inline.

| Read | Canonical encoding | ext | `media_type` |
|---|---|---|---|
| `text`, `value`, `attr`, `title`, `url` | UTF-8 text, the value as bound | `.txt` | `text/plain; charset=utf-8` |
| `html` (no target, `document`, target, `inner=#true`, `outer=#true`, `shadow=#true`) | UTF-8 text. An element read is its innerHTML (`inner=#true` spells the default) or, with `outer=#true`, its outerHTML; the rendered document (no target) is the document element's outerHTML and starts with its doctype. | `.html` | `text/html; charset=utf-8` |
| `html all=#true` | NDJSON, one `{"index":N,"html":"…"}` per match (innerHTML, outerHTML with `outer=#true`), in document order, `\n` after each line | `.ndjson` | `application/x-ndjson` |
| `html source=#true` | the main document's response body as CDP returns it, decoded from base64 when CDP flags it | by type: `text/html`→`.html`, `*/json` or `+json`→`.json`, `*/xml` or `+xml`→`.xml`, `text/plain`→`.txt`, else `.bin` | the server's `Content-Type`, trimmed, or `application/octet-stream` when it is absent |
| `list` | NDJSON, one row per line: a JSON scalar for a plain row, a JSON object for a `field` row | `.ndjson` | `application/x-ndjson` |
| `eval` | compact JSON of the answered value, with a trailing `\n` | `.json` | `application/json` |

A `source` body that is not valid UTF-8 is always saved, whatever its size or `save`. Its bound variable holds the lossy UTF-8 decoding. If a secret is bound in the run, it declares `binary-artifacts-unscanned` (`record.rs:91`), as downloads do. `eval` keeps its 64 KiB answer bound (`exec/mod.rs:303`, `eval-result-too-large`). Saving does not lift that bound.

### 1.5 The redaction funnel, in order

The order is normative:

1. **Bind.** The variable holds the full, unredacted value in memory. Later checks and interpolations use it, exactly as today.
2. **Redact leaves.** Every string leaf of the value (each row field, each `html` string) goes through `vault.redact` (`secrets.rs:141`). A leaf that equals a secret form whole becomes `«secret:<name>»`. A form inside a longer leaf becomes `«redacted»`. Redacting leaves before encoding means a JSON-escaped secret can never slip past a byte scrub.
3. **Encode** the redacted value canonically (§1.4).
4. **Verify.** `found_in` runs over the encoded bytes. A hit fails the step as `redaction-failed` (infra), as `write_body` does (`exec/mod.rs:1222`).
5. **Measure** `bytes` as the encoded length.
6. **Decide** between saved and inline (§2).
7. **If saved:** write the bytes, then compute `sha256` over exactly the bytes written.
8. **Preview.** `observed` is cut from the encoded, redacted bytes (§1.6).

A `source` body is redacted as one text, when it is UTF-8, before step 3.

At the end of the run, the leak scan (`exec/mod.rs` `finish`, today events only) also reads every `captures/` text file back with `found_in`. This catches a secret bound after the file was written. A hit counts toward `LeakScan::Hit`, so the run exits 1, and the file is **withheld**: it is deleted, the step's artifact is dropped from the final records, and the manifest entry's `rel`, `sha256` and `inline` are all `null`. Those three being null together means withheld, and nothing else does. A withheld step also loses its `observed` preview and its capture `inline`, which are the file's own bytes.

The same rule holds for a value written before it was bound as a secret. In a session, a secret a later command binds can equal text an earlier command already put on the wire (an inline capture, an `observed`, an `accepted` KDL line). Lines already sent cannot be recalled, so that value has leaked. Every line the session writes, on stdout and in the transcript alike, is redacted against the vault as of the write (object keys, strings, and numbers whose whole literal is a secret form); the one exception is `provider_call`, whose inputs go to the host provider in clear, and whose transcript copy is redacted. The same bytes are teed to `session/wire.ndjson` in the run tree (an additive record, read back against the final vault at the end). When a command ends and the vault gained secrets during it, the transcript is scanned for forms of them: each line that held one is a leak hit (`report.leak_hits`, so `Cause::LeakHit`, exit 1), the command's status is `fail`, and its `result` carries `leaked_earlier: <n>`, the number of wire lines that carried a later-bound secret (a count, never a value; `0` on every result otherwise). The transcript is then rewritten without those forms, so no line is counted twice. Events the level keeps off the wire are never counted. The run tree's `events.ndjson` and `result.json` are rendered from copies scrubbed against the final vault. Each command's document, persisted as `session/NNNN-<id>.kdl` before it is vetted, is written redacted against the vault as of the write, and every persisted document is read back with `found_in` and rewritten redacted when a command grows the vault and again at the end (`session/commands.rs` `scrub_documents`); one that cannot be redacted is removed, and the command or session ends as infra with `redaction-failed` naming it as withheld. A `result` is on the wire at every level, so its `captures` inline values count as wire lines whatever the level. A one-shot run emits its events only after the whole walk, so it has no such window.

What `secret` means for a capture: `secret=#true` binds the value as `SecretSource::Capture`. The capture is never written to a file (§1.1). Its manifest entry is inline, with `inline` set to `"«secret:<name>»"` and `bytes` set to that marker's UTF-8 length, never the real value's length. Consumers must expect `«redacted»` inside any saved or inline capture wherever a bound secret occurred. Redaction covers only values webprobe was told are secret (plan §5.8).

### 1.6 The step record of a saved capture

The artifact is pushed to `Detail.artifacts` as `{kind:"capture", path, rel, sha256, bytes, media_type}` (§7 gives the extended `Artifact`).

`Detail.observed` holds the **preview**: the first `CAPTURE_PREVIEW_BYTES = 512` bytes of the canonical encoding, cut back to a UTF-8 character boundary. The cut can split the `«redacted»` marker; it can never expose a secret, because redaction came first.

`Detail` gains `observed_truncated: bool`. It is `true` exactly when the preview is shorter than `bytes`. An inline capture's `observed` is unchanged from today (the rendered value, `exec/mod.rs:320`) and its `observed_truncated` is `false`.

On the wire, `observed_truncated` is written right after `observed`, on every step whose `capture` is non-null, and is absent on every other step. This follows the precedent of `provider_via` (`json.rs:178`).

`text` encoding: a truncated capture prints the preview, then ` … [<rel> <bytes> bytes]`.

`diff` (`load.rs:37` `CapturedStep`) gains `capture_sha256: Option<String>`, and compares it beside `observed`. Two saved captures with equal previews and different digests are a `change`, never `same`.

---

## 2. `capture-storage` and the inline ceilings (W4.2)

Header item, at most once per document (existing `header-repeated`):

```kdl
capture-storage inline                      // default when absent: today's behaviour
capture-storage artifacts min-bytes=4096    // min-bytes defaults to 4096
```

- `artifacts`: a saveable capture (§1.1) with `save` absent is saved iff `bytes >= min-bytes`. `min-bytes=0` saves every saveable capture.
- `inline`: only `save=#true` saves.
- `min-bytes` takes `0..=1048576`. Anything else is a vet refusal, `capture-storage-min-bytes`, exit 2.
- Session segments have no header (`js_packages.md`, "a segment holds no header"). `init` gains `"capture_storage": {"mode": "inline"|"artifacts", "min_bytes": 4096}`, which applies to every segment of the session.

Run-time ceilings. Both are refusals, never truncation:

| Constant | Value | Rule |
|---|---|---|
| `INLINE_CAPTURE_MAX_BYTES` | 1 048 576 | An inline capture (not saved, whatever the reason) whose `bytes` exceeds this fails its step with `capture-too-large-inline`. |
| `INLINE_TOTAL_MAX_BYTES` | 8 388 608 | The sum of `bytes` over the inline captures of one run, or of one session command, may not exceed this. The capture that crosses the line fails with `capture-too-large-inline`, and the message names the total. |

`capture-too-large-inline` is a new `Code` (`code.rs`): class `Error` (exit 3), not retryable. It applies to every capturing read, saveable or not. It is a step error, not an "own miss", so `optional=#true` does **not** absorb it.

How this fits the session line cap: `LINE_CAP` (16 MiB, `session/protocol.rs:16`) bounds input lines today, and W6 advertises it as `hello.max_line_bytes`. A command's `result` line carries at most 8 MiB of inline values in `captures`. Its step events each carry at most 1 MiB. Saved captures put only the preview on the wire. So no output line the session writes exceeds 16 MiB.

The same totals keep `result.json`, which carries each inline value twice (once in the event's `observed`, once in `captures`), far below the 64 MiB load cap (`load.rs:17`). Session run trees accumulate across commands: a long session's records grow with its commands, as they do today.

`hello` gains `"max_inline_capture_bytes": 1048576`, beside W6's `max_line_bytes` and `max_session_ms`.

---

### 2.1 List accumulation (W9)

A `list … append-to=NAME` loop adds no field to the result. The accumulation belongs to the outermost `repeat` or `each` that contains every read appending to NAME (plan code `append-owner-split` refuses reads in different loops), so the record below is written once per accumulation, never per loop. The accumulation is a `list` capture like any other: when the loop that owns it ends, the whole binding is recorded once, settled by the same funnel (§1.5, saved or inline per `capture-storage` and `save=`, redacted, ceilings of §2 applied to the accumulated bytes, so a long accumulation can fail with `capture-too-large-inline`). The per-iteration reads record their own page rows as before; the binding's single record carries the total, and an `append-limit=` crossed under `append-overflow=elide` is declared as the summary limitation `append truncated: N rows past limit` (kind `append-truncated`, `N` the dropped rows, never zero). Under `fail`, the step that would cross the bound fails with the new runtime `Code` `append-overflow` (class `Error`, exit 3, not retryable); a secret read's message names the bound and no counts. An aborted loop records no partial binding and leaves none bound. The reads of one name agree on `secret=` and `save=`, so the one record is secret or clear, saved or inline, as a whole. A secret list stays a secret capture (never saved, marker inline). Both additions are additive (R1).

## 3. The capture manifest (W4.3)

### 3.1 Element shape

One element per step record whose `capture` is non-null, that is, every capture that executed and bound a value. Optional misses and refused reads have no element.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | the `as=` name |
| `kind` | string | the read's node name: the same value as the step event's `capture.type` (`json.rs:130`), for example `html`, `list`, `screenshot` or `download` |
| `step` | string | the step path. In a session it carries the `cmd:<id>/` prefix, as step events do (`session/events.rs:88`). |
| `seq` | u64 \| null | the step record's event number. This field is an addition to the plan's shape. In a session it is the wire `seq` of the step's event; for a step the level filter keeps off the wire it is `null`, never a segment-local number, and the entry is identified by `step`, `name` and `rel`. |
| `rel` | string \| null | the path relative to the run tree for a file-valued capture. `null` when inline or withheld. |
| `sha256` | string \| null | the hex digest of the file's bytes. `null` when inline or withheld. |
| `bytes` | u64 | the canonical encoding's length (§1.4), or the file's length for `screenshot` and `download` |
| `inline` | JSON \| null | the redacted value when not saved: a string for scalar reads, an array for `list` (rows as in the NDJSON lines) and for `html all` (`{index, html}` objects), any JSON for `eval`. `null` when saved or withheld. |
| `media_type` | string \| null | the canonical encoding's type (§1.4), whether inline or saved. `image/png` for `screenshot`. For `download`, the artifact's `media_type` (§7), which may be `null`. |
| `secret` | bool | `secret=#true`, or a provider answer marked secret |

File-valued captures:

- a saved read: its `captures/…` artifact.
- `screenshot … as=` and `download … as=`: today they bind a path (`exec/mod.rs:2920`, `:2678`). Their entry points at the step's `shots/…` or `downloads/…` artifact.

Every other capture is inline.

Invariant: `summary.captures.len() == summary.counts.captures` (`summary.rs:65`). Both count step records with a capture. W1's `captures_executed` counts the non-optional subset and is a separate field.

### 3.2 Where it appears

| Place | Content | Ordering | Written |
|---|---|---|---|
| `result.json` `verdict.summary.captures` (and the ndjson verdict line's `summary`) | every element of the run | ascending `seq`, which is execution order | at persist, as today |
| `<run>/captures.ndjson` | the same elements, one per line, each prefixed `"schemaVersion":1` like `events.ndjson` lines (`json.rs:39` `versioned`). An empty file when there are none. | the same | once, atomically, at persist, beside `result.json`. It is **not** streamed during the run: live streaming is the session's step events. |
| session `result` of `run` and `op` | the elements made by that command only | ascending `seq` | with the result |
| session run tree `captures.ndjson` and summary | every command's elements, paths prefixed | wire order | at session persist |

`captures.ndjson` joins `RUN_RECORDS` (`lib.rs:48`, which becomes `[&str; 4]`). `persist` (`lib.rs:688`) writes it in `write_all` and checks it in `absent`. A missing file is `persistence-failed`, like the other record files. Every verb that writes the record files writes it, so `vet` writes an empty one.

---

## 4. Meters (W5, W6.3)

### 4.1 Object

`meters` schema 1. Keys are in this order. Types are shown as `u64|null` where R2 applies.

| Key | Type | Definition |
|---|---|---|
| `schema` | 1 | The meters' own version. It rises only with an additive change, like `schemaVersion`. |
| `queued_ms` | u64 | The wait from enqueue to grant (`QueueProgress::Granted.queued_ms`). It is `0` in a session command's interval (the queue was paid at `init`). |
| `queue_bypassed` | u64 | How many later requests were granted ahead of this one while it waited: the count of `QueueProgress::Backfilled` events it received (`progress.rs:40`). Same scoping as `queued_ms`. |
| `browser_wall_ms` | u64\|null | The scope's share of the grant's wall time (§4.3). `null` when no grant was held (lease timeout or refusal). |
| `command_wall_ms` | u64\|null | Session only: the time from the command's `accepted` to its `result`, excluding idle time. The session summary holds the sum over its commands. `null` in a `run` and in `ready`. |
| `reservation` | object\|null | `{mem_mib: u64, millicores: u64, origin, cpu_origin}`. `origin` is the **memory** origin and `cpu_origin` is the CPU origin. Each takes one of `"default"`, `"learned"` or `"declared"` (`lease/src/reserve.rs:48` `Origin`; a clamped learned value is still `"learned"`). `null` before the reservation is resolved. |
| `mem_mib_ms` | u64\|null | `reservation.mem_mib × browser_wall_ms`, exact integer product, in the same scope. `null` iff either factor is null. This is the charge loam bills. |
| `cpu_usec` | u64\|null | The CPU time the grant's cgroup consumed in the scope's interval: the delta of `cpu.stat usage_usec` (v2), or of `cpuacct.usage`/1000 (v1), over the interval. `null` when unreadable. |
| `peak` | object | `{mem_bytes: u64\|null, cpu_millicores_smoothed: u64\|null}`. These are high-water marks **since the grant**, in every scope including a session command, read at the scope's end: `memory.peak` (v2) or `memory.max_usage_in_bytes` (v1), and the sampler's smoothed peak. Equal to today's `run.json` `peaks` and summary `grant.peak_mem_mib`, but in bytes and millicores. |
| `net_counted` | string | `"cdp-network-events"` when `net` is an object. `"unavailable"` when `net` is `null`. |
| `net` | object\|null | §4.2. `null` when the engine does not declare `Capability::NetworkCounters`, or when no browser ran in the scope. |
| `http_step` | object | `{requests, bytes_in, bytes_out}` (u64), counted in webprobe's own `http` client wrapper. Always an object, with zeros when there are no `http` steps. `bytes_in` is the status line plus headers plus body bytes as received, before content decoding. `bytes_out` is the request line plus headers plus body. |

### 4.2 `net`

```
{requests: u64, failed: u64, bytes_in: u64, bytes_out: u64, by_origin: [ {origin, requests, failed, bytes_in, bytes_out} ]}
```

- Counting is approximate and labelled by `net_counted`: the counter reads CDP network events, so it includes answers the network never carried (the HTTP cache, service workers), which are not excluded. A billing reader treats `net` as the browser's own account of its requests.
- Source: an always-on counter in the driver over the CDP events already subscribed (`driver/src/page.rs:2082`). It covers every page, popup and out-of-process-iframe session the driver attaches to. It reads no bodies and writes no HAR. Only `http:` and `https:` request URLs count. `data:`, `blob:`, `about:`, WebSocket frames, service-worker and cache hits do not count (plan §5.4).
- `requests`: `Network.requestWillBeSent` events, each redirect hop counted.
- `failed`: `Network.loadingFailed` events, including requests blocked by `route` and guards.
- `bytes_in`: the sum of `Network.loadingFinished.encodedDataLength`.
- `bytes_out`: the sum, over requests, of the method plus URL plus each header's `name + value + 4`, plus the `postData` length.
- `by_origin`:
  - `origin` is `scheme://host[:port]`, lowercase, with the default port omitted, IPv6 bracketed, and no userinfo, path or query. It is the origin the browser requested, before `--map-host`.
  - Sort by `bytes_in` descending, then `requests` descending, then `origin` ascending, and keep the top 16.
  - With more than 16 origins, a 17th element `{"origin":"other", …}` sums the rest. `other` cannot collide with an origin, since it has no scheme.
  - Redaction: an origin that contains, or is contained in, any bound secret form is written as `«redacted»`. This uses a new `Secrets::overlaps(text)`.
- `net/summary.json` (W4.5) is written at persist when `net` is non-null. It holds `{"schemaVersion":1, "counted":…, totals…, "by_origin":[…uncapped, same element and order…]}`. It is declared only when written.

### 4.3 Scopes and the partition of wall time

Let `G` be the grant instant and `R` the release instant (browser reaped, lease released). Release precedes the record writes: `session/mod.rs` `decide` releases, then persists. Every interval below is computed as the difference of cumulative milliseconds since `G`, rounded once, so the parts sum exactly to the whole.

| Scope | Interval | Appears in |
|---|---|---|
| run (`webprobe run`) | `G..R` | `run.json` `meters`, `result.json` `verdict.summary.meters` |
| session launch | `G..ready` | `ready.meters` (W6.6 adds the reservation to `ready`; it also carries this object) |
| session command (`run`, `op`, `vars`, `reset`, `cancel`'s acknowledged result) | from the end of the previous scope (`ready` or the previous `result`) to this `result`. The idle time before a command is charged to it. | that command's `result.meters` |
| session tail | from the last `result` to `R` | only inside the whole |
| session whole | `G..R` | session `run.json` and summary `meters` |

Invariant (fixture-pinned): `ready.browser_wall_ms + Σ result.browser_wall_ms + tail == summary.browser_wall_ms`. `cpu_usec`, `net.*` and `http_step.*` partition the same way, as deltas over the same intervals.

`reset` (W6.2) reports a normal command scope. It covers the time spent tearing down pages and contexts, and the idle time before it. Its `captures` is `[]`. The counters are not reset: the next scope starts where `reset`'s ended. `peak.*` stays grant-scoped across `reset`.

### 4.4 Where `meters` is null

- A verb that never queues (`vet`): `run.json` `meters` is `null`.
- A refused document has no summary, so there is no `meters` there.
- A lease timeout or refusal: `meters` is an object with `queued_ms` set and the browser fields `null`, `net: null` and `net_counted: "unavailable"`.
- Meters never affect the verdict or the exit.

### 4.5 A meter that equals a secret

A secret's value can equal a number's whole literal (a `--set pin=7368491` against 7368491 bytes in). One rule holds for every number the run writes, on the session wire and in every persisted record alike (`SecretVault::redact_json` for a parsed value, `SecretVault::seal_json` for encoded bytes): a number whose **whole literal** is a bound secret's form is written as the JSON string `"«secret:<name>»"` in its place, the name encoded as JSON text. A number that only contains the digits (`13300` under `pin=3300`) stays a number, and a secret form inside a string or an object key is scrubbed as before (`«redacted»`, or the marker when the whole string is the form). If the marker would itself contain a secret form (a secret named like its value), nothing is written and the run ends `redaction-failed`.

`seal_json` is applied to `events.ndjson`, `result.json`, `captures.ndjson`, `run.json` (`Provenance::bytes`, interim and final writes) and the ndjson, json and agent encodings on stdout, and then reads the bytes back by token: a form inside a key or a string (outside markers), or a number whose whole literal is a form, fails the write. A form that merely occurs in the digits of another number is no leak.

So a `u64` field of this contract (`meters.*`, `peaks.*`, `queued_ms`, `duration_ms`, `seq`, counts, sizes) is `u64` or string when the run bound a secret that equals it, and a consumer must accept the marker string there; the in-tree readers do (`runs prune` reads an unknown clock, `diff` and `capture` read an unknown `seq` as the step after the previous one and an unknown tally as zero). The change is additive: a run with no such secret writes the same bytes as before, no key is added or renamed, and `schemaVersion` and `meters.schema` stay `1`.

`run.json` keeps `peaks` and `grant` unchanged, and gains `meters` (initialised `null` in `Provenance::open`, `input.rs:150`, and filled at release).

---

## 5. `verdict.retryable` (W11.2)

Definition: re-running the same document, with the same inputs, on the same host, with nothing changed by anyone, may produce a different exit. The cause is in the host, the transport or the queue, not in the document or the page's content.

Computed from the **winning cause** only (`outcome.rs` `Verdict::cause`). If the cause names a code, the code's flag decides. Otherwise the exit's default decides. Implement it as a fourth column of the `codes!` table (`code.rs:48`), so each code keeps one row, plus `Exit::retryable_default()`.

Exit defaults (`exit.rs:59`), used when the cause has no code:

| Code | Name | Default | Why |
|---|---|---|---|
| 0 | pass | false | nothing to retry |
| 1 | fail | false | a judgement of the page, and leak hits are deterministic |
| 2 | invalid | false | the document is refused before any lease |
| 3 | error | false | the page or document misbehaved (`locator-zero` and the like) |
| 4 | infra | true | host, queue or backend |
| 5 | vacuous | false | the walk is deterministic |
| 6 | usage | false | the command line is wrong |
| 130 | interrupted | true | stopped from outside; the document was never judged |
| 143 | interrupted | true | the same |

Code overrides. Every code not listed takes its exit's default.

- **`error` codes that are retryable (true), decided by the cause:** the cause carries its own flag over the code's.
  - `navigation-failed`: true for a transport failure and for the HTTP statuses 408, 429 and 5xx; false for any other HTTP status (404, 403, ...), for a document that answered no observable status, for a history entry that does not exist, and for a request the document's own `route … abort` blocked. A navigation the `allow-hosts` guard refused is a code of its own, `host-refused`: false.
  - `http-failed`: the same split for an `http` step: true for a transport failure and the statuses 408, 429 and 5xx, false for another status and for a request that could not be built.
  - `source-unavailable`: true when the browser's transport failed reading the body; false when no response was observed, the source watch was not armed, or the body was not decodable.
- **`infra` codes that are not retryable (false):** the cause persists until someone changes the host or the document.

| Code | Why |
|---|---|
| `node-toolchain-unavailable` | host setup |
| `lightpanda-missing`, `browser-install-missing`, `browser-install-unverifiable` | install state; `warm` fixes it, a retry does not |
| `browser-checksum-mismatch` | integrity; never retried blind |
| `browser-path-shared-cache`, `browser-path-missing` | command-line override |
| `binary-lacks-extensions`, `binary-lacks-client-cert`, `binary-lacks-persistent-profile` | build choice |
| `profile-version-newer` | profile state |
| `nss-tools-missing`, `policy-write-refused` | host setup |
| `request-will-not-fit` | the reservation exceeds the budget |
| `cgroup-delegation-missing` | host setup |
| `ledger-unusable` | host setup |
| `launch-without-grant`, `driver-unavailable` | internal defect |
| `serve-exited` | the serve command is broken |
| `pin-exists` | state |
| `input-too-large` | the input |
| `redaction-failed` | deterministic over the same values |

- Every other infra code is true, including:
  - `lease-timeout`, `run-timeout`, `backend-launch-failed`, `backend-crashed`.
  - `over-reservation-kill`: learned peaks raise the next reservation.
  - `browser-install-busy`, `browser-served-refused`, `mtls-install-busy`.
  - `scope-create-failed`, `probe-unreadable`, `id-reuse`, `persistence-failed`.
  - `serve-port-occupied`, `serve-readiness-expired`, `serve-port-lingering`, `serve-unhealthy`, `serve-crashed`.
  - `node-package-failed`, `external-tool-timeout`, `provider-unreachable`, `provider-timeout`, `run-live`.
  - `secret-unreachable`, `secret-timeout`: a secret source's program is missing, could not start, or outlived its bound, itself or through a process it left that would not die.
  - `fetch-incomplete` (exit 3): the next connection may bring the whole body.
  - A `fetch`'s `http-failed` on a chain past five redirects is false: the same chain answers the same way again.
- `dynamic-vacuous` is false, and `sigint`/`sigterm` are true, both through their defaults.
- New codes declare the flag in the table row. `capture-too-large-inline` and W1's `capture-below-min` are false; so are `secret-unresolved`, since the same reference is refused again until someone signs in, grants access or corrects the document, and `secret-malformed`, since the same source answers the same malformed line again until its program or the reference changes.

Where it appears:

- Every verdict event, as `"retryable": bool`, right after `reason` (`json.rs:80`). This covers ndjson, `result.json` `verdict`, the vet and refusal verdicts, and the session's own final verdict.
- The `agent` summary object, after `reason` (`agent.rs:61`).
- `run.json`, beside `exit_name`.
- Every session `result`, computed from that command's cause: a refused command (`invalid`) is false, and a `cancel`-acknowledged one (`interrupted`) is true.
- `VerdictRecord` (`event.rs:461`) gains `retryable: bool`, set by `new(exit)` from the default, by `from_summary` from `verdict.cause()`, and by a new `with_code(code)` that both writes today's `"code"` field (`session/mod.rs` `decide`) and sets the flag.

---

## 6. `cache_key` (W11.4)

Preimage: UTF-8 bytes, each line ending in `\n`, in this order.

```
webprobe-cache-key/1
webprobe <webprobe version, as `webprobe --version --json` prints it: the presented version, without the commit `webprobe --version` appends>
document <sha256 hex of the document bytes: stdin for `run`, the `kdl` string for a session `run`>
schema <hello.schema, verbatim>
browser <class> <engine> <version> <variant or ->
init <sha256 hex>                 session `run` only: the digest of the session's result-affecting `init` fields (below)
set <name> <len>:<value>          one line per effective --set / `set` pair (last wins), sorted by name bytewise
host-file <rel path> <sha256 hex>  one line per `run.json` host_files entry, sorted by path bytewise
import <rel path> <sha256 hex>     one line per imported fragment, its path under the document root and the digest of its bytes, sorted by path bytewise
```

- The document bytes name an `import`, not what it brings in, so each imported file's bytes are a preimage line. A fragment that cannot be read again withholds the key.
- The session `init` digest is the sha256 hex of the canonical JSON (keys sorted, no whitespace) of `{capture_storage: {artifacts, min_bytes}, class, guards: {console, csp_violation, external, page_error}, ignore_https_errors, level, purpose, serve: [[name, dir], ...] sorted, timeout_ms}`, with the guard modes as lower-case words, `level` as spelled (default `steps`) and `timeout_ms` resolved to its default. The label, root, reservation and provider claims are not in it: none changes what a segment observes.
- `cache_key = "sha256:" + hex(sha256(preimage))`.
- The webprobe version is part of the key: a behaviour fix between versions with the same schema must miss rather than serve a stale result. A false miss costs a fetch; a false hit returns a wrong value.
- `<len>` is the value's byte length in decimal. Length-prefixing keeps values with spaces or newlines unambiguous. Names are `VarName`s.
- `browser` is taken from the resolved browser record (`browsers/resolve.rs:118`: `class`, `kind`, `version`, `variant`). W7 `capabilities` must report the same four tokens per class, so loam can compute the key before a run.
- `schema` changes once when W2 makes `hello.schema` the kdlith canonical `sha256:<hex>` (today it is the bare hex of `session/mod.rs:871`). Caches keyed before W2 simply miss.

`cache_key` is `null`, meaning no key and so no memoisation, when any of these hold:

- a `set` or `--set` value is secret (`set` triple's `bool`, `session/protocol.rs:323`), or the document has any `env` read or `provider` step. Such an input is either secret or absent from the preimage, and no key is ever derived from a secret.
- the browser `version` is `null`, or `--browser-path` or `--light-binary` overrides it.
- `--map-host` or `--tls-host` is in force, or a persistent profile is reused.
- the document or the session serves a directory or a command (`serve`): the served origin carries a port no other run shares.
- it is a session `op` command, or a session `run` command that does not start from clean state. Clean state means the first command after `ready` or after a successful `reset`.

Where it appears:

- `run.json` `cache_key`.
- `result.json` `verdict.summary.cache_key`.
- session `result` of `run` commands. It is `null` on every other command type and on the session summary.

---

## 6a. `browser` provenance (W11.5)

A run record names the build that produced it. `run.json` `browser` (`browsers/resolve.rs` `Resolved::record`) gains `engine`, the token `cache_key` already pins (`chromium` for the chromium and headless-shell kinds, otherwise the kind's spelling: `firefox`, `webkit`, `lightpanda`). Beside the existing `version`, the summary copies both:

```json
"summary": { ..., "browser": { "engine": "chromium", "version": "139.0.7258.66" } }
```

- `summary.browser` is `null` when the verb resolved no browser (`vet`, or a run refused before resolution). It is never absent.
- Inside it, `engine` and `version` are each `null` where unknown: a `--browser-path` or `--light-binary` override has no installed kind, so neither is known, and none is derived from the file name or a version probe. A value is copied from the resolved record, never fabricated.
- A session's `summary` event carries the same object, filled from the session's resolved browser. A session's `ready` line gains `run_dir`, the absolute path of its run directory (the same string as the older `artifacts`). A session's `result` events carry no `browser`: it is a property of the whole run, and `ready.browser` already reports it per session.
- Both values are build identifiers, not text from a page, and carry no secret.

## 7. Artifact record extension (W4.4)

`Artifact` gains `bytes`, `media_type`, `url` and `suggested_name`. Every kind carries `bytes` and `media_type`. Only `download` writes `url` and `suggested_name` to the wire.

| Kind | `bytes` | `media_type` |
|---|---|---|
| `screenshot` | file length | `image/png` |
| `download` | file length | `null` in this revision. It is never guessed from the extension; a later additive change may match `Network.responseReceived`. |
| `capture` | §1.4 | §1.4 |
| `har` | file length | `application/json` |
| `axe` | file length | `application/json` |
| `http-body` | file length | the response `Content-Type`, or `null` |
| `fetch-body` | file length | the response `Content-Type`, or `null`; the one text artifact never redacted and never scanned |
| `cookie-jar` | file length | `application/json` |

Download fields:

- `url`: `Page.downloadWillBegin.url`. `null` on light, which polls (`driver/src/context.rs:1113`).
- `suggested_name`: `Page.downloadWillBegin.suggestedFilename`. This is the browser's name, which is the `Content-Disposition` filename when the server sent one and the URL's basename otherwise. `null` on light.

Downloads emit **no** artifact today: `download` sets only `observed` (`exec/mod.rs:2676`). This change adds the `download` artifact with `sha256` computed over the file. `url`, `suggested_name` and `media_type` pass the funnel. `url` may carry a token in its query, so it is redacted like any text.

---

## 8. Additivity

Every change in sections 1 through 7 adds a field, a key, a file or a code. None renames, removes or retypes anything. No existing field changes meaning.

- `observed` keeps "the read's value" for every inline capture. For a saved capture it is the preview, marked by `observed_truncated: true`. Only an opt-in (`save`, `capture-storage artifacts`) produces that state.
- `peaks`, `grant`, `queued_ms`, `queue_outcome` and `counts.captures` are untouched.
- `ArtifactKind` `"html"` → `"capture"` is a spelling no record ever carried.

`schemaVersion` stays 1. New wire keys:

| Record | New keys |
|---|---|
| step event | `observed_truncated` (capture steps only); artifact `bytes` and `media_type`; download artifact `url` and `suggested_name`; the `cookie-jar` artifact kind and its `jar_sha256` (§7a) |
| verdict | `retryable` |
| summary | `captures`, `meters`, `cache_key` and `browser`, appended after `jar_fingerprint` (`json.rs:526`) |
| `run.json` | `meters`, `cache_key`, `retryable`, `browser.engine`; `identity` and `proxy` when declared (§7b) |
| run tree | `captures/`, `captures.ndjson`, `net/summary.json` |
| session | `hello.max_inline_capture_bytes`, `init.capture_storage`, `ready.meters`, and `result.retryable`, `result.captures`, `result.meters` and `result.cache_key` (`commands.rs:565`, `:595`) |

**Not additive. These are behaviour changes, stated explicitly:**

1. An inline capture over 1 MiB, or a run's inline captures summing over 8 MiB, succeeds today. After this change it exits 3 with `capture-too-large-inline`. The plan chose this ("refused, not truncated silently"). Any existing document this hits was already producing multi-megabyte event lines.
2. `captures.ndjson` becomes a declared record file. Failing to write it is `persistence-failed` (exit 4) where today the run would pass. This is the same rule the other three record files already follow.
3. `run.json` `read_copy` (the path and digest of the root-anchored file kdlith once read the stdin document from) is removed: the document is read in memory and no such file exists. No schema, contract or document listed the field; its digest is `input.sha256`.

The session wire's keys are published as `contracts/webprobe-session-1.schema.json`: within `/1` it gains optional fields and event types and never sets `additionalProperties: false` on an outbound object, so a reader that validates with it ignores unknown keys. `#/$defs/out` names the event types it knows, each branch pinned by its `type` constant; a reader skips an event of a type it does not name and validates the rest. Its outbound enum-like fields (`result.status`, `result.code`, `summary.end`, `summary.exit_code`, `step.status` and the rest) are typed as plain strings or integers, with the values published so far in `#/$defs/*_known`: a new value is additive, and a reader treats one it does not know as other. Every outbound value after `hello` passes the secret redaction, so a number whose literal is a bound secret's form arrives as the string `«secret:<name>»`, which the schema admits wherever an outbound integer stands. A new session key or value is added to the schema in the same change; the fixtures lane holds every line the binary writes in its browser-free session cases to the schema.

Byte-for-byte golden fixtures, such as `tests/fixtures/report/*` and `session/*.ndjson`, gain the new keys and must be regenerated in the same change. That is expected for additive keys and does not make the change breaking.

---

## 9. Secrets: every new leak path and its rule

| Path | Risk | Rule |
|---|---|---|
| preview `observed` | a cut through a secret form leaves a prefix | §1.5: cut after redaction. The step funnel scrubs it again. |
| `inline` | the raw value | leaf redaction before encoding (§1.5), then `found_in` verification |
| `sha256` of a capture | the digest of a secret-bearing value | the digest covers only the redacted bytes written (R3). Secret captures are never saved, so they have no digest. A file withheld by the leak scan has its digest nulled. |
| `bytes` of a secret capture | the value's length | `bytes` is the marker's length (§1.5) |
| a secret bound after a file was written | the file holds a later secret | the end-of-run leak scan reads every `captures/` file, and a hit withholds the file and exits 1 |
| `by_origin` | a secret host, or userinfo in a URL | origins carry no userinfo. An origin that overlaps a secret form becomes `«redacted»`. |
| download `url`, `suggested_name`, `media_type` | a token in the query string | funnel (`redact_step` gains these fields, `secrets.rs:333`) |
| `cache_key` | the hash of a secret input | the key is `null` whenever a secret, `env` or `provider` input exists (§6) |
| capture filenames | — | the name is a document `VarName`, never a value |
| `net/summary.json` | origins | the same redaction as `by_origin` |
| a saved jar's `sha256` and `jar_sha256` | the digest of a file that holds cookie values the document asked for | the jar is the one file written unredacted by request (§7a); its digest is over the whole file, which carries a `saved_at` time, so saves a second apart differ in digest even with the same cookies. The cookie values themselves stay out of every record and event (`secret=#true`). |
| the proxy credential | the `user:password` of a secret param | never in the document, the argv, `run.json` or any record: the document names the param (`${NAME}`), the vault binds its value at the seed, the driver holds it for the proxy's `Fetch.authRequired` and prints nothing (`Debug` is `<redacted>`). `run.json` records `proxy.url`, `proxy.bypass` and `proxy.authenticated` only. |
| `identity` | a user agent or language | not a secret: declared in the document and recorded verbatim in `run.json`. |

Pre-existing and unchanged: `host_files` digests cover files under the root, and those files may hold cookie jars.

---

### 7a. Saved cookie jars (W8)

`cookies save=PATH` writes a `webprobe-cookie-jar/1` file under the document root and now records it: one artifact of kind `cookie-jar` on the step, `path` the file, `rel` the `save=` path as written, `sha256` and `bytes` over the file's bytes, `media_type` `application/json`. The kind is a new value of the closed `kind` vocabulary (additive). The artifact also writes `jar_sha256` on the wire, a copy of `sha256`: the two are always equal, because the artifact is the file as written and the file is never rewritten or redacted (the document asked for the values; `secret=#true` keeps them out of the run tree, not out of the file). `jar_sha256` exists so a consumer that stores the jar elsewhere can name the jar's identity in a field that no other kind carries. No other kind writes it.

The file gains two optional properties, `saved_at` (RFC 3339 UTC, to the second, for example `2026-12-08T12:00:00Z`) and `urls` (the URLs of the context's pages when the jar was saved, each reduced to scheme, host, port and path: userinfo, query and fragment are dropped, and `about:blank` is skipped). A jar without them stays valid: `load-cookies` accepts every jar it accepted, and a loader ignores the two properties. The JSON Schema of the file is `contracts/webprobe-cookie-jar-1.schema.json`. It lives beside, not under, `schema/`: `schema/` holds the published document schema alone. A context with no navigated page writes `"urls": []`.

### 7b. `run.json` provenance of the pass-through opt-ins (W8)

Two optional keys, written only when the document declared the option, so a run without it carries no key:

```json
"identity": [{"context": "named", "user_agent": "Acme/1.0", "accept_language": "de-DE"}],
"proxy": {"url": "http://egress.example:3128", "bypass": "*.internal.example", "authenticated": true}
```

`identity` lists the identities the document's contexts declared, in document order, with the context's name (`null` for an unnamed one); a property the context left out is `null`, meaning the browser's own value stands. The two are recorded before the browser launches, as declared. `proxy` holds the url as written (no userinfo can reach it: it is refused at vet), the `bypass=` list as written (webprobe also adds the run's mapped hostnames and `*.localhost` to the browser's list, visible in `browser.launch.argv`), and `authenticated`, whether a credential was supplied. The credential is in neither key.

## 10. Rust sketches

The `report` crate encodes by hand through `Value` (`json.rs`). It has no serde derive, so the serde names below are the JSON keys `json.rs` writes.

```rust
// pkg/rs/report/src/record.rs
pub enum ArtifactKind { Screenshot, Download, Capture /* was Html */, Har, Axe, HttpBody, CookieJar, FetchBody }
// spelling: ["screenshot","download","capture","har","axe","http-body","cookie-jar",
//            "fetch-body"]

#[non_exhaustive]
pub struct Artifact {
    pub kind: ArtifactKind,
    pub path: PathBuf,                  // "path"
    pub rel: String,                    // "rel"
    pub sha256: String,                 // "sha256"
    pub bytes: u64,                     // "bytes"        new
    pub media_type: Option<String>,     // "media_type"   new, null where unknown
    pub download: Option<DownloadMeta>, // new, flattened: written only for kind=download
}
#[non_exhaustive]
pub struct DownloadMeta {
    pub url: Option<String>,            // "url"
    pub suggested_name: Option<String>, // "suggested_name"
}

pub struct Detail { /* … */ pub observed: Option<String>, pub observed_truncated: bool, /* new */ }
pub const CAPTURE_PREVIEW_BYTES: usize = 512;
pub const INLINE_CAPTURE_MAX_BYTES: u64 = 1 << 20;
pub const INLINE_TOTAL_MAX_BYTES: u64 = 8 << 20;

// pkg/rs/report/src/summary.rs
#[non_exhaustive]
pub struct CaptureEntry {
    pub name: String,                   // "name"
    pub kind: String,                   // "kind"
    pub step: String,                   // "step"
    pub seq: u64,                       // "seq"
    pub rel: Option<String>,            // "rel"
    pub sha256: Option<String>,         // "sha256"
    pub bytes: u64,                     // "bytes"
    pub inline: Option<Value>,          // "inline"  (event::Value; Str for scalars, List for rows)
    pub media_type: Option<String>,     // "media_type"
    pub secret: bool,                   // "secret"
}

#[derive(Clone, Copy)] pub enum ReservationOrigin { Default, Learned, Declared } // "default"|"learned"|"declared"
#[derive(Clone, Copy)] pub enum NetCounted { CdpNetworkEvents, Unavailable }     // "cdp-network-events"|"unavailable"

#[non_exhaustive]
pub struct Meters {                     // "schema": 1 is written first
    pub queued_ms: u64,
    pub queue_bypassed: u64,
    pub browser_wall_ms: Option<u64>,
    pub command_wall_ms: Option<u64>,
    pub reservation: Option<MeterReservation>,
    pub mem_mib_ms: Option<u64>,        // derived; checked_mul, never stored independently
    pub cpu_usec: Option<u64>,
    pub peak: MeterPeak,
    pub net: Option<NetMeters>,         // net_counted derived: Some → CdpNetworkEvents
    pub http_step: HttpMeters,
}
pub struct MeterReservation { pub mem_mib: u64, pub millicores: u64, pub origin: ReservationOrigin, pub cpu_origin: ReservationOrigin }
pub struct MeterPeak { pub mem_bytes: Option<u64>, pub cpu_millicores_smoothed: Option<u64> }
pub struct NetMeters { pub requests: u64, pub failed: u64, pub bytes_in: u64, pub bytes_out: u64, pub by_origin: Vec<OriginMeters> }
pub struct OriginMeters { pub origin: String, pub requests: u64, pub failed: u64, pub bytes_in: u64, pub bytes_out: u64 }
pub struct HttpMeters { pub requests: u64, pub bytes_in: u64, pub bytes_out: u64 }

// Summary and RunMeta gain:
pub captures: Vec<CaptureEntry>,
pub meters: Option<Meters>,
pub cache_key: Option<String>,

// json.rs: public encoders for the session wire, like summary_object (json.rs:67)
pub fn meters_object(m: &Meters) -> String;
pub fn capture_entry_object(c: &CaptureEntry) -> String;
pub(crate) fn captures_ndjson(entries: &[CaptureEntry]) -> Vec<u8>; // versioned lines

// code.rs: fourth column
codes! { NavigationFailed => "navigation-failed", Error, retry, "…"; LocatorZero => "locator-zero", Error, final, "…"; … }
impl Code { pub fn retryable(self) -> bool; }
impl Exit { pub fn retryable_default(self) -> bool; }
impl Verdict { pub fn retryable(&self) -> bool; }   // cause().code().map_or(exit default, Code::retryable)

// pkg/rs/plan/src/capability.rs
NetworkCounters => "network-counters",

// pkg/rs/report/src/secrets.rs
impl Secrets { pub fn overlaps(&self, text: &str) -> bool; } // form ⊂ text or text ⊂ form
```

---

## 11. Examples

All digests and ids are illustrative.

### 11.1 `result.json` (summary excerpt, run verb, extract document)

```json
{"schemaVersion":1,"events":[…],"verdict":{"type":"verdict","exit_code":0,"exit_name":"pass","reason":"pass","retryable":false,
 "summary":{"runid":"01JF…","class":"full","class_source":"declared",
  "counts":{"checks":{"sites":0,"executed":0,"ok":0,"fail":0,"warn":0,"error":0,"not_run":0},"steps":9,"captures":3},
  "…":"…existing keys unchanged…",
  "jar_fingerprint":null,
  "captures":[
   {"name":"title","kind":"title","step":"page:main/2","seq":4,"rel":null,"sha256":null,"bytes":12,"inline":"Shop listing","media_type":"text/plain; charset=utf-8","secret":false},
   {"name":"items","kind":"list","step":"page:main/4","seq":6,"rel":null,"sha256":null,"bytes":121,"inline":[{"name":"A","href":"/a"},{"name":"B","href":"/b"}],"media_type":"application/x-ndjson","secret":false},
   {"name":"page","kind":"html","step":"page:main/5","seq":7,"rel":"captures/0001-page.html","sha256":"9f2c…e1","bytes":5242880,"inline":null,"media_type":"text/html; charset=utf-8","secret":false}],
  "meters":{"schema":1,"queued_ms":120,"queue_bypassed":0,"browser_wall_ms":8450,"command_wall_ms":null,
   "reservation":{"mem_mib":640,"millicores":1250,"origin":"default","cpu_origin":"default"},
   "mem_mib_ms":5408000,"cpu_usec":1530000,"peak":{"mem_bytes":51200000,"cpu_millicores_smoothed":180},
   "net_counted":"cdp-network-events",
   "net":{"requests":41,"failed":1,"bytes_in":2310044,"bytes_out":18000,
    "by_origin":[{"origin":"https://shop.example","requests":38,"failed":0,"bytes_in":2200000,"bytes_out":16500},
                 {"origin":"https://cdn.example","requests":3,"failed":1,"bytes_in":110044,"bytes_out":1500}]},
   "http_step":{"requests":0,"bytes_in":0,"bytes_out":0}},
  "cache_key":"sha256:4be1…07"}}}
```

### 11.2 Step event with a saved capture (`events.ndjson` line)

```json
{"schemaVersion":1,"type":"step","seq":7,"path":"page:main/5","line":9,"node":"html","label":null,"status":"ok","code":null,
 "observed":"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Shop listing</title>…","observed_truncated":true,
 "expected":null,"capture":{"as":"page","type":"html","secret":false},"show":null,"elisions":[],
 "artifacts":[{"kind":"capture","path":"/root/.local/state/webprobe/runs/01JF…/captures/0001-page.html","rel":"captures/0001-page.html","sha256":"9f2c…e1","bytes":5242880,"media_type":"text/html; charset=utf-8"}],
 "started_ms":2140,"duration_ms":96,"class":"full"}
```

Here `observed` is at most 512 bytes. In a session the same object arrives framed as `{"v":1,"seq":…,"type":"step","id":"c3",…}` with `"path":"cmd:c3/page:main/5"`.

### 11.3 `captures.ndjson`

```
{"schemaVersion":1,"name":"title","kind":"title","step":"page:main/2","seq":4,"rel":null,"sha256":null,"bytes":12,"inline":"Shop listing","media_type":"text/plain; charset=utf-8","secret":false}
{"schemaVersion":1,"name":"token","kind":"text","step":"page:main/3","seq":5,"rel":null,"sha256":null,"bytes":16,"inline":"«secret:token»","media_type":"text/plain; charset=utf-8","secret":true}
{"schemaVersion":1,"name":"page","kind":"html","step":"page:main/5","seq":7,"rel":"captures/0001-page.html","sha256":"9f2c…e1","bytes":5242880,"inline":null,"media_type":"text/html; charset=utf-8","secret":false}
{"schemaVersion":1,"name":"report","kind":"download","step":"page:main/8","seq":11,"rel":"downloads/report.pdf","sha256":"77aa…10","bytes":48213,"inline":null,"media_type":null,"secret":false}
```

### 11.4 Session `result` with meters (a `run` command after `reset`)

```json
{"v":1,"seq":58,"type":"result","id":"c7","status":"pass","code":0,"exit_name":"pass","cancelled":false,"leaked_earlier":0,"duration_ms":812,"retryable":false,
 "counts":{"checks":{"executed":0,"ok":0,"fail":0,"warn":0,"error":0,"not_run":0}},
 "elisions":{"duration_waits":0,"optional_misses":0,"eval_uses":0,"matrix_cells_skipped":0},
 "bindings":[],"precedence_reason":"pass","withheld":[],
 "captures":[{"name":"main","kind":"html","step":"cmd:c7/page:main/3","seq":5,"rel":"captures/0004-main.html","sha256":"c01d…3b","bytes":88123,"inline":null,"media_type":"text/html; charset=utf-8","secret":false}],
 "meters":{"schema":1,"queued_ms":0,"queue_bypassed":0,"browser_wall_ms":1904,"command_wall_ms":812,
  "reservation":{"mem_mib":64,"millicores":300,"origin":"learned","cpu_origin":"default"},
  "mem_mib_ms":121856,"cpu_usec":240000,"peak":{"mem_bytes":61865984,"cpu_millicores_smoothed":210},
  "net_counted":"cdp-network-events","net":{"requests":2,"failed":0,"bytes_in":100451,"bytes_out":503,
   "by_origin":[{"origin":"http://site.localhost:27240","requests":2,"failed":0,"bytes_in":100451,"bytes_out":503}]},
  "http_step":{"requests":0,"bytes_in":0,"bytes_out":0}},
 "cache_key":"sha256:e93f…a2"}
```

This is a light-class session: lightpanda counts network events as chromium does, so `net` reads the same `requests` and `bytes_in` a full session reads for the same page. `browser_wall_ms` (1904) includes the 1092 ms idle time before the command arrived.

---

## 12. Fixtures that pin the contract

| Fixture | Asserts |
|---|---|
| `drive/exec-capture-html-save.kdl` + 5 MiB page | exit 0. Artifact `sha256` equals `sha256sum` of the file. `bytes` equals the file length. `observed` ≤ 512 bytes and `observed_truncated:true`. `result.json` < 64 KiB. One `captures.ndjson` line. |
| `drive/exec-capture-storage-threshold.kdl` (`min-bytes=4096`, values of 4095 and 4096 bytes) | 4095 is inline and 4096 is saved. `bytes` is exact in both. |
| `drive/exec-capture-save-false.kdl` | `save=#false` under `artifacts` stays inline |
| `drive/exec-capture-too-large-inline.kdl` (1 MiB + 1, inline) | exit 3, `capture-too-large-inline`, and `optional=#true` does not absorb it |
| `drive/exec-capture-inline-total.kdl` (9 × 1 MiB inline) | the ninth fails with `capture-too-large-inline` |
| `drive/exec-capture-list-ndjson.kdl` | the saved list file has one row per line. The inline form (a second read, unsaved) equals the parsed lines. |
| `drive/exec-html-forms.kdl` | no target starts with `<!DOCTYPE html>` and holds the script-inserted element. `source=#true` lacks it. `inner`/`all` match golden files. `all` is NDJSON `{index,html}`. |
| `drive/exec-capture-secret-in-page.kdl` | the file holds `«redacted»` and no secret bytes. `sha256` is over the redacted file. |
| `drive/exec-capture-late-secret.kdl` (page saved, then the secret captured) | the leak scan hits, exit 1. The file is deleted. The entry has `rel`, `sha256` and `inline` all null. |
| `vet/refusals/capture-save-secret.kdl`, `capture-save-without-as.kdl`, `capture-storage-min-bytes.kdl` | exit 2 with each code |
| `drive/exec-download.kdl` (extended) | the download artifact has `sha256`, `bytes`, `url` and `suggested_name` (the Content-Disposition filename). On light, `url` and `suggested_name` are null. |
| `drive/exec-meters-net.kdl` (fixture server, known payload; light and full) | `requests` exact, `bytes_in` within 5 %, `mem_mib_ms == reservation.mem_mib * browser_wall_ms`, `net_counted:"cdp-network-events"` |
| `drive/exec-meters-origins.kdl` (20 origins) | 17 `by_origin` entries, the last `"other"`, and sums equal `net` totals |
| `session/meters-per-command.ndjson` | the partition invariant (§4.3) holds exactly. `reset` has `captures:[]` and its own meters. |
| `session/contract.txt`, `vet/session/contract.txt`, `session-contract/` (fixtures lane, `wire/*` cases) | every session fixture line meets or breaks `contracts/webprobe-session-1.schema.json` `#/$defs/in` as its row says; the corpus covers every outbound event type and meets `#/$defs/out`, its refused lines break it, each at the instance path and keyword `out-refused.txt` names. Every line of a vet `verb=session` case meets `#/$defs/out` (`redacted-numbers` with a count written as a redaction marker), and `hello` names the schema's title and published capabilities. A row's `refused=violation` holds exactly when the stream's own case exits 6. `wire/validator/fail-closed` holds the harness validator to refusing, at load, a schema with a fault anywhere (after a refusal, after a match, in a branch no value takes, in an unreferenced definition, in a keyword's value). |
| `session/capture-artifacts.ndjson` | `init.capture_storage` is honoured. Step events carry previews. The `result.captures` paths are prefixed. The session `captures.ndjson` spans commands. |
| `report/retryable/` (replay suite) | one case per exit row (§5 table) and one per override code; `retryable` appears on the verdict, in `run.json` and in the agent summary |
| `report/cache-key/` | a golden preimage gives a golden `cache_key`. A secret `--set`, an `env` read, a provider step, `--map-host`, or a non-clean session command each give `null`. |
| `report/diff/capture-digest/` | two runs with equal previews and different digests produce `change` |
| `report/persistence/captures-ndjson/` | an unwritable `captures.ndjson` gives exit 4 `persistence-failed`, and `run.json` `unpersisted` names it |

---

## 13. Settled questions

Settled by the orchestrator, following the plan's fail-closed principle; none changes a public contract beyond the plan.

| Question | Decision |
|---|---|
| Does `cache_key` include the webprobe version? | Yes (section 6). |
| What does W7 `capabilities` report per class? | The same `class engine version variant` tokens `cache_key` uses, so a host computes the key before a run. |
| Does `save` lift `eval`'s 64 KiB answer cap? | No. The cap is a decision of its own (`10_decisions.md`); a larger extractor result is read with `html`/`text`/`list`. |
| Is the 8 MiB total inline cap kept? | Yes. It keeps a session `result` line under the 16 MiB line cap without silently dropping values. |
