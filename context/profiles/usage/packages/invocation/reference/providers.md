# Providers (draft spec)

Some values a journey needs cannot come from the page or from files:
the one-time code just sent to an address, the newest message in a test
inbox, a row in the application's database. A **provider** answers such
a question. Providers are supplied by the consumer; webprobe ships
none, knows no provider names, and defines only the call and the wire
format. This page stays draft: no provider transport is built yet, so
the `provider` step above is accepted at `webprobe vet` but a `run`
fails closed at it with exit 4 (`provider-unreachable`).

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
keeps the value out of every output.

## Two transports, one wire format

Both transports carry the same JSON requests and responses, so one
provider implementation can serve either.

| Transport        | Used when                                                                            | Served by                                          |
| ---------------- | ------------------------------------------------------------------------------------ | -------------------------------------------------- |
| session callback | the document runs inside a `webprobe session` whose client claimed the provider name | the JavaScript client (see `js_packages.md`)       |
| subprocess       | a one-shot `webprobe run`, or a session that did not claim the name                  | a consumer executable named in a provider manifest |

When both exist for a name, the session claim wins.

## The provider manifest

The manifest is a KDL file in the consumer's tree. webprobe looks for
it in this order and uses the first it finds: `--providers <file>`,
then `$WEBPROBE_PROVIDERS`, then `webprobe-providers.kdl` in the
document root.

```kdl
provider-spec inbox {
    command "tools/inbox-provider" "--profile" "test"
    env-pass INBOX_API_TOKEN
    timeout-ms 30000
    secret-ops otp
}
provider-spec db {
    command "node" "tools/db-provider.mjs"
    timeout-ms 10000
}
```

- `command` is an argument list, run without a shell. A relative
  program path resolves against the manifest's directory and must stay
  inside the document root; an absolute program is allowed only as a
  bare interpreter name found on `PATH` (for example `node`).
- `env-pass` lists the environment variables the provider receives.
  Apart from `PATH`, `HOME` and `LANG`, nothing else is passed.
- `timeout-ms` bounds each call. `secret-ops` marks operations whose
  results are always secret. `ops`, if given, lists the operations so
  that an unknown one is refused at vet.

A document that calls a provider no manifest entry or session claim
declares is refused at vet (exit 2).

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

Calls are serial and correlated by `id`. The provider's stderr goes to
the run's `logs/` directory, redacted. Provider processes run inside
webprobe's resource budget but carry no reservation of their own.

## Failures

| Condition                                                                     | Exit                |
| ----------------------------------------------------------------------------- | ------------------- |
| provider not declared, manifest invalid, `command` leaves the root            | 2, at vet           |
| executable missing, no `hello`, malformed reply, process died, call timed out | 4 (infrastructure)  |
| a well-formed `ok:false` reply, or an operation the provider did not declare  | 3 (execution error) |

There is no retry and no default value: a provider that produces no
value never becomes an empty capture. Polling, such as waiting for an
email to arrive, belongs inside the provider, within its `timeout-ms`,
or around the call in a `retry-until`. `optional=#true` is refused on a
provider step.
