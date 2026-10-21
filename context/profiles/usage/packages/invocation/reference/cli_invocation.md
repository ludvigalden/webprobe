# CLI invocation (draft spec)

The input is always one KDL document on stdin. webprobe reads stdin
itself, bounded by a size cap, and writes the bytes to `input.kdl` in
the run's artifact directory before it validates the document or asks
for a lease. An input over the cap, or an `input.kdl` that cannot be
written, is an infrastructure failure (exit 4), never a run.

## Verbs

| Verb                                                | Does                                                                             | Lease / browser |
| --------------------------------------------------- | -------------------------------------------------------------------------------- | --------------- |
| `webprobe vet`                                      | validate the document and its plan; every refusal happens here                   | no              |
| `webprobe run`                                      | validate, queue for a lease, execute, report, release                            | yes             |
| `webprobe session`                                  | hold one lease and drive it from NDJSON commands on stdin (see `js_packages.md`) | yes             |
| `webprobe explain`                                  | print the resolved plan: steps, class, variables                                 | no              |
| `webprobe schema`                                   | print the document schema                                                        | no              |
| `webprobe browsers install`                         | install webprobe's own checksum-pinned chromium build                            | no              |
| `webprobe browsers list`, `webprobe browsers prune` | list or remove managed browser builds                                            | no              |
| `webprobe prune`                                    | remove old run directories; a dry run unless `--apply` is given                  | no              |

Run `webprobe vet` before handing a document to `run`. An invalid
document is refused before any browser is requested, and `vet` exits
with 0 (valid), 2 (refused), 4 (infrastructure) or 6 (usage) only.

## Flags on `run`

| Flag                                 | Effect                                                                                                   |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `--set NAME=VALUE`                   | binds a document `param`, for example `--set base=https://staging.example.test`                          |
| `--root DIR`                         | the document root for imports and host-file reads                                                        |
| `--class light\|full`                | treated exactly like a `class` declaration; conflicting with the document's own declaration is a refusal |
| `--format text\|ndjson\|json`        | the output encoding (default `text`)                                                                     |
| `--level quiet\|steps\|trace\|debug` | the verbosity level (default `steps`)                                                                    |
| `--artifacts DIR`                    | where the run directory is created                                                                       |
| `--bail`                             | stop at the first FAIL instead of running every matrix cell                                              |
| `--providers FILE`                   | the provider manifest (see `providers.md`)                                                               |

Encoding and level are set only from the command line (or, for the
level, a `WEBPROBE_LEVEL` default below the flag). A document cannot
set either. Misused flags exit 6 before stdin is read.

## The document root

Imports and host-file reads (`const-from`, `read-file`, `glob`) resolve
against one document root, chosen in this order: `--root`, then the
document's `root` header item, then the working directory. Paths are
relative; an absolute path, a `.` or `..` segment, or a path that leaves
the root after symlinks are resolved is refused. Imports go one level
deep: an imported fragment file cannot import further.

## Run artifacts

Each run gets one directory, by default under
`$XDG_STATE_HOME/webprobe/runs/<runid>/` (falling back to
`~/.local/state/webprobe/runs/`). The run id is the id of the run's
lease. The directory is the durable record of the run; there is no
other result store.

```text
runs/<runid>/
├── input.kdl        the stdin bytes, verbatim
├── run.json         run record: lease, digests, class, counts, exit code
├── events.ndjson    the per-step event stream (always at trace level)
├── result.json      the end-of-run document
├── shots/           screenshots, each with a JSON sidecar
├── downloads/       downloaded files
├── net/             response captures
└── logs/            browser, console and provider logs
```

`webprobe run < <artifacts>/input.kdl`, from the same document root,
reproduces a run. `events.ndjson` and `result.json` are written whatever
`--format` and `--level` say, so a `quiet` run still leaves full
evidence. A declared artifact that could not be written fails the run
(exit 4); a missing file never passes silently.

## Browsers

The full class launches only webprobe's own browser build, installed by
`webprobe browsers install`, or an explicitly configured path. A
configured path that resolves into a browser cache shared with other
tools is refused. The release binary never bundles a browser.
