# CLI invocation (draft)

The input is always one KDL document on stdin. The draft verbs:

| Verb | Does | Browser |
|---|---|---|
| `webprobe run` | validate, queue for a lease, execute, report, release | yes |
| `webprobe vet` | validate the document and the execution plan; refusals happen here | no |
| `webprobe explain` | print the resolved plan: steps, browser class, variables | no |
| `webprobe schema` | print the document schema | no |
| `webprobe session` | hold one lease open; read NDJSON commands (KDL fragments or typed ops) on stdin and stream results; release when the pipe closes | yes |
| `webprobe browsers install` | download webprobe's own checksum-pinned chromium build | no |

Draft flags on `run`:

- `--set NAME=VALUE` overrides a document-level `let` parameter, for
  example `--set base=https://staging.example.test`;
- `--output text|ndjson|json` overrides the document's `output`;
- `--verbosity quiet|steps|trace|debug` overrides `verbosity`;
- `--artifacts DIR` sets where the run's artifacts are written;
- `--bail` stops at the first FAIL instead of collecting every check.

Every run writes its input text to `input.kdl` in the run's artifact
directory, so `webprobe run < <artifacts>/input.kdl` reproduces it.
Imports in a stdin document resolve relative to a declared root
(draft: `--root`, defaulting to the working directory).

Run `webprobe vet` before handing a document to `run`: an invalid
document is refused before any browser is requested.

The full class launches only webprobe's own browser install (from
`webprobe browsers install`) or an explicitly configured path, never a
browser cache shared with other tools: a configured path that resolves
into the shared Playwright browser cache is refused. To drive webprobe from
JavaScript, see `js_packages.md`.
