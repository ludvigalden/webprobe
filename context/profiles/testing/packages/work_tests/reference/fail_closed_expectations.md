# Fail-closed expectations (draft)

Write tests that cannot pass by accident, and read results the same way.

- **Exit 0 means checked.** A run passes only if at least one check or
  capture executed and none FAILed. A run where every branch was
  skipped is vacuous (exit 5), not green.
- **Every elision is listed.** Duration waits, `optional` misses,
  skipped matrix cells, and script-step uses appear in the summary.
  Read the elision list before trusting a pass.
- **Infrastructure is not a result.** No lease, a missing browser, or an
  unreachable provider is exit 4. Report it as "not run", never as a
  pass or a FAIL of the behaviour.
- **No class downgrade.** A full document never runs on light.
- **Layout needs full.** Do not express a geometry or style check
  through a script step on light; it reads placeholder values.
- **Durations are evidence.** Each step records its duration; a
  zero-second pass suggests nothing ran.
- **Record the literal exit code** of the unpiped `webprobe run`; a
  pipeline reports its last command's status, not webprobe's.
