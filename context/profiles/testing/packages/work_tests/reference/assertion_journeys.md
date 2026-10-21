# Assertion journeys (draft)

A journey drives the page through a user flow and asserts at each stage.

1. **Capture, then assert.** Read a value with `as=`, then compare it
   with `expect`. Keep reads and assertions separate so the observed
   value appears in the result line.
   ```kdl
   text "role=status" as=notice
   expect "${notice}" contains "code sent" label="request code: notice shown"
   ```
2. **Label every check.** The label is the result line's name; write it
   so that a FAIL line explains itself without the document.
3. **Wait on state, not time.** Use `wait <locator> visible`, a response
   expectation, or `retry-until`. Use `wait-at-least <ms> reason="…"` only
   when a fixed delay is part of the behaviour under test (for example a
   hover-intent delay); each use is capped and listed as an elision.
   The cap is 1000 ms by default; a document may raise it in its header
   to at most 5000 ms, with a reason. Anything longer is a condition
   wait, not a fixed one.
4. **Cover the negative leg.** Exercise the wrong input and assert the
   error state (alert visible, colour, status code, no session cookie)
   before the happy path.
5. **Assert responses alongside the page.** A step that triggers a
   request can capture it (`expect-response=` on the action; draft) and
   assert its status.
6. **Collect, do not bail.** By default every check in a page runs and
   reports; an execution error (navigation failure, missing action
   target) aborts the page. Use `--bail` only for fast local loops.
7. **Several pages, one context.** Steps that need a shared cookie jar
   across pages belong to one browser context; the context/page split is
   still being defined.
