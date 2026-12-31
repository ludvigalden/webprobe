# The session wire contract

`webprobe session` speaks `webprobe-session/1`: NDJSON, one JSON object
per line, commands on stdin and events on stdout, diagnostics on
stderr. The contract is published as a JSON Schema (draft 2020-12) at
`contracts/webprobe-session-1.schema.json` in the webprobe repository,
`$id`
`https://github.com/ludvigalden/webprobe/contracts/webprobe-session-1.schema.json`.
What each command and event means is in `js_packages.md` ("Sessions"
and "A long-lived host"); this page is the framing a host builds
against.

## Framing

1. `hello` is the first line out. webprobe writes it before it reads
   stdin, takes a lease or starts a browser.
2. `init` is answered by `ready`. The host's first line is `init`;
   `ready` carries the init's `id` once the lease is held and the
   browser is up. A refused `init` is answered by a `result` with status
   `invalid` instead, and nothing follows it.
3. Each command the session starts ends with exactly one `result`,
   the command's last line, with its `id`. Events of the command
   (`accepted`, `step`, `provider_call`, notes) come before it. `close`
   is the one command without a result. One that a deadline, a `cancel` or
   a failure stopped tells the steps it finished too, and its
   `precedence_reason` names the step it stopped in; one a deadline or a
   failure stopped also carries `counts` and `elisions`. A `provide` answers
   a `provider_call` and is no command; one that comes after its call ended
   (a deadline, a cancel) is ignored. A client that ends its input while a
   call waits has said that no answer comes: the command ends
   `provider-timeout` (exit 4) at once, or at its own `deadline_ms` where
   it has one, and the queued commands go on. The guarantee covers the commands
   the session starts, not every line it read. The channel is FIFO and
   the reader runs ahead of the commands:
   - a command running when the session times out ends `interrupted`;
   - a protocol violation (or an over-long line) cancels the running
     command at its next step boundary, so it ends `interrupted` with
     `"cancelled": true` (unless it finished first). Commands read
     before the bad line still run, each with its `result`, and only
     then come `protocol-error` and `summary`. Commands after the bad
     line get no `result`;
   - a command read and still queued when the session ends on its
     timeout or on infrastructure, or sent after `close`, gets no
     `result`;
   - a signal to the webprobe process ends it at once, the running
     command without its `result`: the stream's end is the end of the
     command, and its run tree records the interrupt.

   A host that sends one command at a time and waits for its `result`
   never has one queued.
4. `close` comes before EOF. A host that wants the session judged over
   its commands sends `close` and then closes stdin; webprobe writes
   `summary` (`"end": "close"`), releases the lease and exits with the
   session's verdict.
5. EOF without `close` stays exit 130, fail-closed. Closing stdin
   without `close` ends the session as `"end": "end-of-input"`; the
   lease is released and the exit is 130 (interrupted), as a signal
   would end it, whatever the commands did.

So a host:

1. reads lines until `hello`, and refuses the session unless
   `protocol` is `"webprobe-session/1"` and `capabilities` holds what
   it needs;
2. sends `init`, and reads until `ready` (or a `result` or
   `protocol-error` with no `ready`, after which the process exits);
3. sends one command at a time and reads until that command's
   `result`, answering any `provider_call` with a `provide` on the way;
4. sends `close`, reads `summary`, closes stdin and waits for the exit.

Every outbound line carries `v` (1), `seq` (from 1, one per line),
`type`, and `id`: the command the event belongs to, or `null` for the
session's own events (`hello`, queue and lease progress, notes,
`protocol-error`, `summary`). Every command carries `v`, `type` and a
fresh `id` (at most 128 bytes; a reused one is a protocol violation),
`provide` excepted, which is keyed by `call`. The real stdin of a
`reset` is `{"v":1,"id":"r1","type":"reset"}`.

A session that ends before `ready` writes no `summary`: its last line
is `protocol-error`, the init's `result`, or nothing at all when the
infrastructure failed (said on stderr, exit 4). A protocol violation
after `ready` cancels the running command, lets the commands read
before the bad line finish with their results, then writes
`protocol-error`, then `summary` with `"end": "protocol-error"`, and
exits 6.

## The schema

The schema covers both directions, and a line is validated against
one of two entry points by its direction:

- `#/$defs/in`: one line a host may send (`init`, `run`, `op`, `vars`,
  `provide`, `reset`, `cancel`, `close`);
- `#/$defs/out`: one line webprobe may write (`hello`, `ready`,
  `accepted`, `step`, `queue`, `lease`, `class`, `flow`,
  `provider_call`, `protocol-error`, `result`, `summary`).

The schema's root asserts nothing and is not for validating lines. The
definitions under `#/$defs/<name>` (each message,
`meters`, `capture`, `reservation`, the `*_known` lists) are what the
two entry points are built from.

A host validates its own commands against `#/$defs/in` and webprobe's
lines against `#/$defs/out`, with any draft 2020-12 validator that
resolves `$ref` by `$id`: `op load_cookies_json` refers to
`webprobe-cookie-jar-1.schema.json` beside it, so load both. For
example, with the Python `jsonschema` package:

```python
import json
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

docs = [json.load(open(f"contracts/{name}")) for name in
        ("webprobe-session-1.schema.json", "webprobe-cookie-jar-1.schema.json")]
registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
out = Draft202012Validator({"$ref": docs[0]["$id"] + "#/$defs/out"}, registry=registry)
known = {docs[0]["$defs"][b["$ref"].rsplit("/", 1)[1]]["properties"]["type"]["const"]
         for b in docs[0]["$defs"]["out"]["oneOf"]}
event = json.loads(line)
if event.get("type") in known:  # a type it does not name is a later build's: skip it
    out.validate(event)
```

An event whose `type` the schema does not name comes from a later /1
build. A reader skips it, treating it as "other", and does not
validate it: `#/$defs/out` names only the types it knows and refuses
any other. Validate a line against `#/$defs/out` exactly when its
`type` is one a branch of `#/$defs/out`'s `oneOf` pins with its
`const`, as above.

A line is UTF-8 and never empty: one that is not is a protocol
violation, as one that is no JSON object is. A `result`'s `refusals`,
the `line` of its `failed_step`, and the `line` and the `path` of a `step`
count from the segment's own first line (a step of an imported file from
that file's); a `path` also names the page bare steps run in.

A line valid against `#/$defs/in` can still be refused: by the
session's state (a reused `id`, a `cancel` of an id the session never
read, a `provide` for a call never made or already answered, a first line that is not
`init`, a second `init`), and by checks that weigh a field against the
class, the host or the files (`guard.csp_violation: "fail"` on the
light class, a reservation outside the budget, a `serve` directory
outside the root, a segment that does not vet or whose own braces do
not balance, a `set` or `serve` name that does not match
`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, a secret under 4 bytes). The schema refuses everything the reader refuses for its shape
(a protocol violation, exit 6) and the values a command's result
refuses on their own (`reset` with `keep_jar: true`, a
`load_cookies_json` jar that is not a `webprobe-cookie-jar/1` object).

The reader types the same fields the schema types: a wrongly typed
`init.class`, `init.label`, `init.root`, `init.level`, `init.providers`
entry, `init.reserve` figure, `vars.names` entry, `op.children` or `set`
envelope `secret` is a protocol violation (exit 6) that names the
field, never a field read as absent or an entry dropped. Validate every
command against `#/$defs/in` before sending it all the same, so that a
refused line fails at the host and not in the session.

`v` is the integer `1`. The reader refuses a non-integer literal such
as `1.0`, but the schema cannot: JSON Schema 2020-12 counts `1.0` as
the integer 1. Write `1`.

Additivity: within `/1`, the outbound side may change in three ways,
and only these:

- new event types, each a new branch appended at the end of
  `#/$defs/out`'s `oneOf`: an object schema that requires `type` and
  pins it with a `const` string no other branch holds, as every branch
  does;
- new values appended to a `#/$defs/*_known` list (`end_known`,
  `status_known`, `exit_code_known` and the rest), for the enum-like
  fields `summary.end`, `summary.exit_code`, `summary.exit_name`,
  `summary.purpose`, `result.status`, `result.code`,
  `result.exit_name`, `step.status`, `ready.grant.class`,
  `ready.browser.class`, `ready.browser.source`, `meters.net_counted`
  and the reservation origins;
- new optional properties on an outbound object.

Anything else needs a new major (`webprobe-session/2`). That includes a
new consistency rule between fields, an `allOf` entry such as the
status-to-code rules in `#/$defs/status_code`. The schema matches what
a reader must do. A reader ignores keys it does not know, skips an
event type it does not know, and treats an enum-like value it does not
know as "other"; it never refuses the line. So the schema never sets
`additionalProperties` to `false` on an outbound object, its
`#/$defs/out` branches are told apart by their `type` constants, and
it types each enum-like outbound field as a plain string or integer,
with the published values in the `*_known` list for a host to match
on. `summary.exit_code` never carries 143:
a signal ends the process before any `summary` is written. Inbound
enums stay closed where the reader refuses other values. A new
capability is appended to
`hello.capabilities`; the names published so far are
`#/$defs/capability_known`. Inbound, webprobe ignores a key it does not
read, except inside `init.guard` and `init.capture_storage`, where an
unknown key is a violation; a host checks `hello.capabilities` before
it sends a newer field to a webprobe that might ignore it.

Redaction: any outbound value may be a redaction marker. webprobe
redacts every line after `hello` against the secrets bound so far,
before it writes it. A string holding a secret carries `«redacted»` in
its place. A string that is a secret, whole, becomes
`«secret:<name>»`. A number whose whole literal is a secret's form
becomes that same string. A secret is 4 bytes or more, so this can
happen to 1000 and above: a PIN or a one-time code bound as a secret
turns a `duration_ms`, a byte count or a `seq` of the same value into
`"«secret:pin»"`. The schema admits `#/$defs/redacted` wherever an
outbound integer stands, and `#/$defs/redacted_text` beside every
outbound string it constrains further than `string`. A host that
binds numeric secrets reads such a field as unknown, not as a number.
`provider_call` is written in clear on stdout; only the run tree's
transcript keeps it redacted. Object keys and the event `type` pass
the same redaction, and no schema can describe a mangled key. So a
host binds no secret that occurs in the wire's own field names or
event types (`step`, `status`, `result`, and the rest).

webprobe's own fixtures lane holds every line of every session fixture
to `#/$defs/in`, and every line the binary writes in its browser-free
session cases to `#/$defs/out`; the drive lane holds the lines of its
real-browser sessions to `#/$defs/out`. Both skip a line whose `type`
the schema does not name, as a reader does.

## Mapping for a session-program host

A host that runs webprobe as a session program (one effect per
command) maps its terms this way:

| Host term | webprobe |
|---|---|
| the idle bound, `max_idle_ms` | `init.idle_timeout_ms` (a whole number of ms, 1 to `hello.max_session_ms`); past it the session ends itself with `"end": "idle-timeout"`, judged as `close` would. Do not pass the same value: see below |
| the lifetime bound | `init.timeout_ms` (`"end": "session-timeout"`) |
| one effect's bound | `deadline_ms` on `run` and `op` (`cause: "command-timeout"`) |
| cancelling an effect | `cancel` naming the command's `id`, then the cancel's own `result`. A running target stops at its next step boundary and ends `interrupted`, and a queued one is answered `interrupted` without running. A target that finished first keeps its own status, and the cancel's result says `"applied": false` |
| the start handshake | read `hello`, send `init`, read `ready`. It is not an effect: no `result` follows `ready`, and effect framing starts after it |
| an effect's end | the `result` line whose `id` is the command's |
| a clean shutdown | `close`, then `summary`, then EOF on stdout and the exit |

Effect framing counts from the first command after `ready`: a host that
ended an effect at the next line whose `type` is `result` would read
`hello` and `ready` as stray lines, so it consumes the handshake first.
Closing stdin is not a clean shutdown here: without `close` the
session exits 130 (`end-of-input`), and webprobe does not change that.

The idle bounds race when both sides hold the same one. If the host
closes an idle session at `max_idle_ms` and webprobe ends it at the
same `idle_timeout_ms`, either may act first. The host may write
`close` to a session that has just ended itself, or read a `summary`
it did not ask for. Do one of these instead:

- keep the idle bound on the host side: send `close` when the host's
  idle bound passes, and set no `idle_timeout_ms`, or one comfortably
  above `max_idle_ms` as a backstop for a host that dies;
- or let webprobe own it: set `idle_timeout_ms` below `max_idle_ms`
  and treat a `summary` with `"end": "idle-timeout"` as a normal end.
  Its exit is the session's verdict, as after `close` (0 when every
  command passed). The host's own idle bound then only catches a
  webprobe that stopped answering.
