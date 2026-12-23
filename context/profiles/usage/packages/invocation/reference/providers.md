# Providers

Some values a journey needs cannot come from the page or from files:
the one-time code just sent to an address, the newest message in a test
inbox, a row in the application's database. A **provider** answers such
a question. Providers are supplied by the consumer; webprobe ships
none, knows no provider names, and defines only the call and the wire
format. Both transports are built: a `provider` step is served by a
consumer subprocess or, inside a `webprobe session`, by the client
itself.

## Calling a provider

```kdl
provider inbox otp secret=#true as=code {
    input to "${email}"
}
fill "label=One-time code" "${code}"
```

`inbox`, `otp` and `to` are names the consumer chooses: the provider,
the operation and its inputs. The result binds to `as=` as a typed
value; record fields are reachable as `${code.field}`. `secret=#true`
keeps the value out of every output. `timeout-ms=` bounds the call;
without it the manifest's `timeout-ms` applies, then a 30 s default.

## Two transports, one wire format

Both transports carry the same JSON requests and responses, so one
provider implementation can serve either.

| Transport        | Used when                                                                            | Served by                                          |
| ---------------- | ------------------------------------------------------------------------------------ | -------------------------------------------------- |
| session callback | the document runs inside a `webprobe session` whose client claimed the provider name | the JavaScript client (see `js_packages.md`)       |
| subprocess       | a one-shot `webprobe run`, or a session that did not claim the name                  | a consumer executable named in a provider manifest |

When both exist for a name, the session claim wins. The step record
says which channel answered in its `provider_via` field (`callback` or
`subprocess`).

## The provider manifest

The manifest is a KDL file in the consumer's tree. `webprobe vet` and
`webprobe run` look for it in this order and use the first they find: the
`--providers <file>` flag, then `$WEBPROBE_PROVIDERS`, then
`webprobe-providers.kdl` in the document root. A `webprobe session`
discovers it the same way without the flag: the environment, then the
session root's own file.

```kdl
provider-spec inbox {
    command "tools/inbox-provider" "--profile" "test"
    env-pass INBOX_API_TOKEN
    timeout-ms 30000
    secret-ops otp
    ops otp message
}
provider-spec db {
    command "node" "tools/db-provider.mjs"
    timeout-ms 10000
}
secret-source vaultmod {
    command "vaultmod" "get" "{secret}"
    env-pass VAULTMOD_PROFILE
    timeout-ms 10000
}
```

- `command` is an argument list, run without a shell. A slashed
  program path resolves against the manifest's directory and must stay
  inside the document root; a slash-free name that names a file beside
  the manifest resolves there; any other slash-free name resolves on
  `PATH` (an interpreter by bare name). An absolute program path is
  refused. The arguments are passed as written, and the program starts in
  the directory webprobe was started in: a relative path among them
  (`"python3" "tools/inbox.py"`) counts from there, not from `--root`.
- What a provider writes to stderr is kept in the run's
  `logs/provider-<name>.log`; one that ends before it says hello fails
  with the path of that file, not with its words: they can hold a value
  `env-pass` gave it, which webprobe does not know as a secret.
- `env-pass` lists the environment variables the provider receives.
  Apart from `PATH`, `HOME` and `LANG`, nothing else is passed.
- `timeout-ms` bounds each call. `secret-ops` marks operations whose
  results are always secret. `ops`, if given, lists the operations, so
  an unknown one is refused at the call without starting a process.

A document that calls a provider no manifest entry or session claim
declares is refused at vet (exit 2, `provider-undeclared`); a manifest
that cannot be read, parsed or contained is refused the same way
(`provider-manifest-invalid`). A manifest named by the flag or the
environment is checked even when the document calls no provider, so
`webprobe vet --providers <file>` validates a manifest on its own; the
root's own file is read only when the document calls a provider.
`optional=#true` on a provider step is
refused at vet too: a provider miss is never absorbed into a warn.

## Command sources of secrets

The same file declares the command sources a document's `secret
"<source>:<key>"` steps read (`document_anatomy.md`). A source is a
program started once per reference that answers the secret on its
standard output:

```kdl
secret-source vaultmod {
    command "vaultmod" "get" "{secret}"
    env-pass VAULTMOD_PROFILE
    timeout-ms 10000
}
```

- `command` resolves as a provider's does. Exactly one of its words is
  the placeholder `{secret}`, which receives the key as one whole
  argument: a key can never splice itself into another word.
- `env-pass` is the allowlist the source receives beyond `PATH`, `HOME`
  and `LANG`.
- `timeout-ms` bounds each resolution, unless the step names its own.
- A source may not be named `op` or `env`: a reference with that head
  names a built-in source and would never reach it.
- A name is declared once. Two `secret-source` declarations of one name
  are refused as `provider-manifest-invalid`, naming the name. So is a
  `provider-spec` name declared twice.

A manifest whose `secret-source` breaks one of these rules is refused
as `provider-manifest-invalid`. A `secret` naming a source no manifest
declares is refused at vet (`secret-source-undeclared`). The two
built-in sources — `op://…` and `env:NAME` — need no declaration, and
`op` need not be installed for a document to vet.

## The subprocess protocol

A provider process is started on the first call in a run and reused for
the rest of the run; its stdin is closed when the run ends. It speaks
NDJSON on stdin and stdout and speaks first:

```text
provider → {"v":1,"type":"hello","provider":"inbox","ops":["otp","message"]}
webprobe → {"v":1,"type":"call","id":"p7","op":"otp","input":{"to":"member@example.test"},"deadline_ms":30000}
provider → {"v":1,"type":"result","id":"p7","ok":true,"value":"493021"}
provider → {"v":1,"type":"result","id":"p7","ok":false,"error":{"code":"no-message","message":"no code within window"}}
```

Calls are serial and correlated by `id`; a result may carry
`"secret":true` to mark its value secret. The provider's stderr goes to
the run's `logs/provider-<name>.log`, redacted. Provider processes run
inside webprobe's resource budget, under the run's own grant, but carry
no reservation of their own.

## The session callback

Inside a session whose `init` claimed the provider name, webprobe emits
one `provider_call` event and blocks the running command until the
client answers:

```text
webprobe → {"v":1,"seq":6,"type":"provider_call","id":"c2","call":"p1","provider":"inbox","op":"otp","input":{"to":"…"},"deadline_ms":30000}
client   → {"v":1,"type":"provide","call":"p1","ok":true,"value":"493021"}
```

The answer's shape is the wire's `result` frame keyed by `call`. The
inputs reach the client in clear — the client is the provider here —
and the event never enters the run tree's records.

## Failures

| Condition                                                                     | Exit                |
| ----------------------------------------------------------------------------- | ------------------- |
| provider not declared, manifest invalid, `command` leaves the root            | 2, at vet           |
| executable missing, no `hello`, malformed reply, process died, call timed out | 4 (infrastructure)  |
| a well-formed `ok:false` reply, or an operation the provider did not declare  | 3 (execution error) |

There is no retry and no default value: a provider that produces no
value never becomes an empty capture. Polling, such as waiting for an
email to arrive, belongs inside the provider, within its `timeout-ms`,
or around the call in a `retry-until`.
