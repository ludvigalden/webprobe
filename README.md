# webprobe

webprobe opens a page in a browser, does what a KDL document says and
tells whether its checks held. It is made for developers and coding
agents that want to verify a web page, or read data off one, from the
command line.

```kdl
// page.kdl
probe "home page" {
    class light
    base "https://example.com"
    page {
        goto "/"
        title as=title
        expect "${title}" eq "Example Domain"
        text "css=h1" as=heading
        expect "${heading}" contains "Example"
    }
}
```

```sh
webprobe vet < page.kdl   # check the document, without a browser
webprobe run < page.kdl   # run it
```

```
class light (declared)
·      page/title:7 title = Example Domain
ok     page/expect:8 expect
·      page/text:9 heading = Example Domain
ok     page/expect:10 expect
verdict: exit 0 pass — pass
checks: 2 executed / 2 sites; 0 not run
…
run: /home/you/.local/state/webprobe/runs/01MADVD74G3K1KWBKVMYSTB95Y
```

- Exit 0 is a pass, 1 a failed check, 2 a document webprobe refuses, 3 a
  step that could not be done, 4 a fault of the host or the browser.
- `class light` is a small, fast engine without layout; `class full` is
  Chromium, for clicks by position, screenshots and sizes.
- A step names an element by CSS (`css=h1`), by role and name
  (`role=button[name="Save"]`), by label (`label="Email"`) or by its text.
- A step that reads (`text`, `attr`, `count`, `list`) binds a name with
  `as=`; a check compares values, so read first, then `expect`.
- `webprobe browsers install` fetches the pinned browsers, and
  `webprobe doctor` says what a host lacks.

The reference is under `context/profiles/usage/packages/invocation/reference/`:
[the document](context/profiles/usage/packages/invocation/reference/document_anatomy.md),
[the command line](context/profiles/usage/packages/invocation/reference/cli_invocation.md),
[the exit codes](context/profiles/usage/packages/invocation/reference/exit_codes.md)
and [the browser classes](context/profiles/usage/packages/invocation/reference/browser_classes.md).
Example documents are in `tests/fixtures/drive/`.
