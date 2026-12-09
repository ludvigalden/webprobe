# Session wire fixtures

One NDJSON command stream per file, driven through the real
`webprobe session` binary by the drive suite's `mode=session` rows
(`tests/fixtures/drive/expect.txt`). `{{BASE}}` rewrites to a served
loopback copy of the drive suite's page, `{{CLASS}}` to the row's
class and, on a `tls=1` row, `{{TLS}}` to a self-signed origin the
way an exec row's does. Feeding ends at the last line, so a case whose last command is
not `close` judges the end-of-input abort path. The `overflow=1` row
feeds one line past the 16 MiB cap from the harness itself. A row with
`provide=` answers each `provider_call` event mid-stream with the
row's JSON value, as a client serving a claimed provider would. A row
with `cancel=<id>` sends the cancel for the named command once the
wire accepts it, as a client cancelling an overlong wait would; its
`prompt_ms=<bound>` bounds the interrupted result's duration against
the cancelled wait's own timeout.
A row with `step-nodes=<a,b,…>` judges the node of every `step` event
the stream carries, exactly and in order, so it pins what the init
level admits onto the wire.
A row with `stdout=<token>` or `stdout-lacks=<token>` judges the raw
wire text for that token's presence or absence.
An init may carry `serve`, mapping names to directories resolved under
the init `root` (relative to the suite's working directory, the repo
root); the origin binds as the named session variable, and a dir that
escapes the root refuses the init (exit 2).
A row with `hold=1` keeps stdin open after the last line, so the
session must end itself (the idle bound); `status-after=released`
then runs `webprobe status` and requires that it no longer lists the
grant `ready` named. `{{HOST}}` rewrites to the served page's
`host:port`, for a cookie jar's `domain`. A row with `meters=reset`
judges the meter partition of a stream of `run`, `reset`, `run`,
`vars`: a `cache_key` on each `run` (the one after the reset starts
from clean state again) and none on the `reset` or the `vars`.

`contract.txt` records what the session wire contract
(`contracts/webprobe-session-1.schema.json`, `#/$defs/in`) makes of
every line of every stream here: `valid`, or `invalid=<lines>` with
`refused=violation|invalid` saying how the binary treats those lines
(`violation` exactly when the stream's `mode=session` rows in
`../drive/expect.txt` expect exit 6, which the lane checks).
The browser-free fixtures lane judges each stream against it (its
`wire/session/*` cases), placeholders rewritten and `{{CLASS}}` under
both classes; a new stream needs its row. The drive suite holds every
line its sessions write to `#/$defs/out`.
