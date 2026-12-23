# Auth and OTP through consumer providers

webprobe ships no sign-in logic: no inbox, no OTP source, no product
prologue. A journey that needs a one-time code or a test-inbox read
gets it from a **provider the consumer supplies**. How providers are
declared, called and failed — the manifest, the two transports, the
wire format, the failure codes — is defined once in the usage
profile's `providers.md`. This page is only the testing pattern: a
`provider` step is served by the consumer's subprocess or by the
session's callback channel, and the journey shape below is the
vocabulary the tool executes.

## The shape of an OTP journey

```kdl
fill "label=Email" "${email}"
response "**/api/sign-in/code" as=req {
    click "role=button[name=\"Send code\"]"
}
expect "${req.status}" eq 202 label="code requested"
wait "label=One-time code" visible
provider inbox otp secret=#true as=code {
    input to "${email}"
}
fill "label=One-time code" "${code}"
```

`inbox`, `otp` and `to` are names the consumer chose for the provider,
the operation and its input; the names come from the consumer's
provider manifest, never from webprobe.

- **The code is a secret.** `secret=#true` keeps it out of every
  output mode and artifact; the leak scan still runs over the run
  directory. Secrets never appear as literals in a document.
- **Fail the negative leg first.** A wrong code must show the error
  state and leave no session cookie (see `assertion_journeys.md`).
- **A provider failure is never a result.** An unreachable or timed-out
  provider is an infrastructure failure (exit 4 — not run); a
  well-formed error reply is an execution error (exit 3). Neither is a
  skipped check, and there is no default value on a miss.
- **Polling has a home.** Waiting for a slow email belongs inside the
  provider within its `timeout-ms`, or around the call in
  `retry-until … max=`. There are no unbounded loops.
- **Prologues are fragments.** Seeding, standard sign-ins and standard
  guards are KDL fragment documents the consumer owns; the journey
  imports them (`import` … `include`) instead of restating them.

Credentials enter through `--set-env` params or `env` reads, never as
literals, nor through `--set`, which the process list shows. The full worked journey is
`examples/sign_in_journey.kdl`.
