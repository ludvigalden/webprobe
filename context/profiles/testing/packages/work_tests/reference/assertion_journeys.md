# Assertion journeys

A journey drives the page through a user flow and asserts at each
stage. The vocabulary — locators, the comparison grammar, variables —
is defined in the usage profile's `document_anatomy.md`; this page is
about arranging it into a test.

1. **Capture, then assert.** Read a value with `as=`, then compare it
   with `expect`. Keeping reads and assertions separate puts the
   observed value in the result line, so a FAIL shows what the page
   actually produced.
   ```kdl
   text "role=status" as=notice
   expect "${notice}" contains "code sent" label="request code: notice shown"
   ```
2. **Label every check.** The label is the result line's name; write it
   so a FAIL line explains itself without the document beside it.
3. **Wait on state, not time.** `wait <locator> <state>`,
   `wait-network-idle`, `wait-animations-settled`, `wait-url` or
   `retry-until` — see `guards_and_waits.md` for the full discipline,
   including the only duration wait and its cap.
4. **Cover the negative leg.** Exercise the wrong input before the
   happy path and assert the refusal state: the alert visible, the
   error colour, the status code — and no session cookie:
   ```kdl
   cookies as=jar
   expect "${jar.count}" eq 0 label="wrong code: no session cookie"
   ```
5. **Assert responses alongside the page.** Wrap the action that
   triggers a request in a `response` block and assert its status:
   ```kdl
   response "**/api/sign-in/code" as=req {
       click "role=button[name=\"Send code\"]"
   }
   expect "${req.status}" eq 202 label="code requested"
   ```
   The read-back binds `status`, `url`, `body`, the browser's own
   `headers` by lower-case name (`${req.headers.x-robots-tag}`), and a
   JSON body's fields as `json` (`${req.json.state}`; a key with `_` or
   another sign in quotes, `#"${req.json["order_id"]}"#`), as `http` binds
   them: a check reads what the browser received, not a second request.
   The pattern is a glob over the request's whole absolute URL —
   scheme, host, port, path and query — and it must match all of it:
   `*` matches within one `/`-separated segment and `**` across
   segments. A path alone (`"/api/sign-in/code"`) or a single leading
   `*` never matches, because the URL starts with `http`; lead with
   `**` to match any origin, and end with `**` if a query string may
   follow. `route` patterns read the same way.
6. **Use the check that fits.** `expect-fields` checks a captured
   record field by field (cookie flags, response headers), one check
   per `is` row. Its operand can be one record (a named `cookies`
   read, a single `style` read, an `http` answer's
   `${req.headers}`) or a list of records, where every record must
   hold each row; an empty list fails. `expect-focused` asserts the active element,
   `expect-ordered` and `expect-same-set` compare lists. All are
   checks; a plain capture never is.
7. **Collect, do not bail.** Inside a page, every check runs and
   reports even after a FAIL; an execution error (navigation failure,
   locator matching nothing) aborts the rest of that page and makes the
   run an error. `--bail` is a matrix policy, not a page policy — see
   `viewport_matrices.md`.
8. **One context, several pages.** The context owns the cookie jar, so
   pages that must share a session belong to one `context` block, and
   `http` requests made there carry the same jar.
9. **Audit with the verbs, not `eval`.** An accessibility audit is one
   `axe` step — webprobe injects the pinned axe-core itself, nothing is
   bundled — and the check is your `expect` over the bound rows:
   ```kdl
   axe tags="wcag2aa" as=violations show=value
   expect "${violations.count}" eq 0 label="no wcag2aa violations"
   ```
   Each row carries `rule`, `impact`, `help`, `url`, `target` and
   `html`, so a FAIL names the rule and where. Every audit also lands
   those rows, redacted, in the run tree's `audits/axe-NNNN.json`
   (one file per `axe` step, declared as the step's `axe` artifact),
   so the per-node evidence survives a text run. A scoped audit narrows
   to one element (`axe "css=#main" tags="wcag2a"`). `lighthouse <url>`
   binds one `{category, score}` row per audited category and, with
   `threshold=`, judges each as a check; it drives a second browser
   inside the run's grant, so a document that runs it reserves for
   two. Both are full-class steps, and both fail closed at exit 4
   (`node-toolchain-unavailable` and family) when the toolchain is
   missing — see `fail_closed_expectations.md`. Session segments run
   both verbs identically, under the session's grant on a full-class
   session.
