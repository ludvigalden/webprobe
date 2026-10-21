# Auth and OTP through consumer providers (draft)

webprobe ships no product-specific sign-in logic. A consumer supplies
it as a **provider**. How providers plug in is not decided yet; one
candidate is a subprocess that webprobe launches and that answers one
JSON request on stdout. Under that candidate, an OTP step would name the
provider command and receive the code as a secret capture:

```kdl
otp source="cmd:./scripts/read-otp --to ${email}" as=code secret=#true
fill "label=One-time code" "${code}"
```

- The code is redacted in every output mode and never printed.
- A provider that fails or times out is an infrastructure failure
  (exit 4), never a skipped check.
- Bounded polling belongs inside the provider or in `retry-until … max=`;
  there are no unbounded loops.
- Product prologues (seeding, sign-in sequences, standard guards) are
  KDL fragment documents the consumer owns and imports.

Credentials come from the environment and are redacted the same way.
The provider mechanism, including whether it is a subprocess at all,
is still being decided.
