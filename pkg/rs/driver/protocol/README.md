# The driver's protocol subset

The files here pin the CDP protocol subset `webprobe-driver` is
generated from. They are never hand-edited; `xtask cdp --vendor`
rewrites them.

- `browser_protocol.json`, `js_protocol.json` — the subset extracted
  from the devtools-protocol JSON at commit
  `8b7f1d955017db8633ecae04cdfa194f731c9eff` ("Roll protocol to
  r1707781", npm `devtools-protocol@0.0.1707781`):
  <https://github.com/ChromeDevTools/devtools-protocol/tree/8b7f1d955017db8633ecae04cdfa194f731c9eff>.
  The full-file sha256 values:

  | File                               | sha256                                                             |
  | ---------------------------------- | ------------------------------------------------------------------ |
  | `browser_protocol.json` (upstream) | `d489df1f09c3370368ab974d78daa801af09da4f3859941925382c80e74a1d61` |
  | `js_protocol.json` (upstream)      | `a149807d24d43d462bc6f07368d3e54fb690e9170d801d8cccbd646565c42d2f` |

  The r1707781 domains here are verified domain-equivalent, modulo
  descriptions and the `binary` type, to chromium `156.0.8078.73` for
  every vendored domain; there is no snapshot at that exact revision.

- `lightpanda.json` — the light backend's own `LP` domain
  (`clickNode`, `fillNode`), written in the upstream shape after
  `src/cdp/domains/lp.zig` in the lightpanda source at commit
  `63665f8180f9528cf951e1af000ec4e833f0faf3`
  (<https://github.com/lightpanda-io/browser>, file sha256
  `1e5ebc2dbceccaa281972a4a7ff0a41789602589d645d64229f87f1691c03abc`).
- `lightpanda-methods.txt` — the vendored commands that backend
  dispatches, from the same commit's `src/cdp/domains/*.zig` dispatch
  tables, intersected with the subset.

Which domains, commands, events and types are vendored is defined in
one place: the allowlist in the xtask `cdp` task. Every domain's types
are the `$ref` closure of its commands and events, plus the types-only
Accessibility domain. To change the subset, edit the allowlist and run
`cargo run -p xtask -- cdp --vendor`; `cdp` regenerates offline from
these files, and `cdp --check` compares without writing. An allowlisted
name missing upstream, a `$ref` that leaves the vendored set, a domain
not in the allowlist, a non-canonical file, or a methods line that is
not a vendored command fails the task and writes nothing.
