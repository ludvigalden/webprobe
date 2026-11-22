Pre-port note dated 2026-11-07; preserved verbatim, may be superseded by the current reference pages.
Scrubbed: host paths, agent-internal paths, private tool names and tracking identifiers (work items, rulings, gaps, findings, questions) are replaced by what they denote.

# 70 — ES layer

Ratified 2026-10-20 as decisions 15 and 16 (`10-decisions.md`).
Precedent: ctxmod's `pkg/es/core`, surveyed in
`an uncommitted work record`.
The API surface was ratified at the 2026-10-21 design gate (design:
`an uncommitted work record`).

## Packages (decision 15)

| Path | Name | Role |
|---|---|---|
| `pkg/es/core/` | `@ludvigalden/webprobe-core` | binary resolution, one-shot runs, `webprobe session` client |
| `pkg/es/vitest/` | `@ludvigalden/webprobe-vitest` | maps a document's checks and the run verdict onto vitest tests and failures |

Both are private workspace packages (ctxmod layout: `pkg/es/` with its
own `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`). They
ship TypeScript source checked by tsc; there is no build step and no
npm publishing yet.

## Contract with the binary

- **Binary resolution:** a configured path → `WEBPROBE_BINARY_PATH` →
  a PATH probe, each candidate verified with `webprobe --version`. No
  match is a typed error, never a silent skip; a configured path that
  fails never falls back to the next candidate.
- **One-shot calls:** async subprocess runs; the KDL document goes on
  stdin; output is JSON, strictly validated against the published
  result schema (an unparseable or schema-violating result is an
  error, not a partial result).
- **Exit codes:** surfaced as a typed union matching the CLI's exit
  strata (`50-fail-closed.md`), so callers can tell FAIL from an
  infrastructure exit.
- **Timeouts:** every call carries one; expiry kills the child and is
  reported as a timeout, distinct from a webprobe exit.

## Sessions (decision 16)

`webprobe session` keeps one browser lease open, reads NDJSON commands
on stdin — KDL fragments or typed ops — and streams results back. The
lease is released when the JS process or the pipe exits. The core
package wraps it as a live session object; one-shot KDL-string runs
stay supported alongside.

This channel is where consumers' escape-hatch residue lives — ordinary
JS computes expected values from host files, databases, or inboxes
between document segments — measured at 444 host-file reads across 91
MBK files and 14 mid-journey DB queries in Skerry
(`an uncommitted work record` §8). The
KDL vocabulary therefore keeps only small, generic file and provider
forms. The two Rust-side prerequisites are the session protocol itself
and a stable, versioned NDJSON event schema. `pkg/es/vitest` suites
drive the real binary and count as work tests.

## Providers (a design decision, ratified 2026-10-21)

One wire format, two transports: the in-session JS callback, and a
consumer-owned subprocess provider for pure-CLI runs (NDJSON on its
stdio, provider-first `hello` with declared ops, id-correlated serial
calls, one lazily started process per provider per run). Manifest:
`--providers` → `$WEBPROBE_PROVIDERS` → `<root>/webprobe-providers.kdl`.
Unreachable or timed-out provider = infra 4; well-formed op error = 3;
no default value on a miss. Providers run inside the run's cgroup,
unreserved. webprobe ships no providers (decision 7).

## Deferred: npm publishing (recorded plan, not scheduled)

- Publish under `@ludvigalden/webprobe-*` with the esbuild approach:
  per-platform optional-dependency binary packages
  (`@ludvigalden/webprobe-linux-arm64`, `-linux-x64`, `-darwin-arm64`,
  …) that the core package resolves before falling back to the chain
  above.
- The plain `@ludvigalden/webprobe` name is reserved for later use.

## Binary distribution (decision 16)

Independent of npm, the binary is distributed the way kdlith and
ctxmod are — ratified by the user's original request: "The
distribution would be similar as how kdlith and ctxmod is
distributed." Following that precedent: `cargo xtask` → GitHub release
`tar.gz` plus `.sha256`, SemVer; the tool installer on this host. No crates.io
publishing.

The distribution story settled the open items (2026-11-07,
the epic/a story issue): `cargo xtask release` builds the deterministic
`webprobe-<version>-<triple>.tar.gz` plus its `.sha256` (one 0755
`webprobe` entry, commit mtime, uid/gid 0, proven by rebuild-and-hash)
and renders the channel's formula from the committed templates
`tools/xtask/formulae/{webprobe,webprobe-beta}.rb` (stable from `main`,
beta `-beta.N` from `beta`, one formula per release). The tap
`ludvigalden/homebrew-webprobe` is created by the owner at the first
tagged release — tagging, pushing, and the tap update are operator
actions the tooling never performs. The darwin cross-build legs
(`--target aarch64-apple-darwin`, `--target x86_64-apple-darwin`) are
established in the tooling but executed nowhere: no macOS host has
built or verified a darwin artifact, and the lease side keeps its
fail-closed darwin refusals (no darwin memory-guard source); closing
that is the owner's to do by naming a macOS host. crates.io stays a
recorded no. The consumer-facing distribution reference (channels,
the tool installer registration, the deliberate absence of a `browser.path`
config surface — `--browser-path` and `WEBPROBE_BROWSER_PATH` are the
sanctioned spelling — and the `/run/webprobe` admin-creation recipe)
lives in the committed usage profile.
