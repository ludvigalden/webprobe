# Session wire fixtures

One NDJSON command stream per file, driven through the real
`webprobe session` binary by the drive suite's `mode=session` rows
(`tests/fixtures/drive/expect.txt`). `{{BASE}}` rewrites to a served
loopback copy of the drive suite's page and `{{CLASS}}` to the row's
class. Feeding ends at the last line, so a case whose last command is
not `close` judges the end-of-input abort path. The `overflow=1` row
feeds one line past the 16 MiB cap from the harness itself.
