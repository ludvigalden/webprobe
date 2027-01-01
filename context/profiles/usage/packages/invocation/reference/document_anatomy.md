# Document anatomy

A document has one root `probe` node. Header items sit directly under
it; steps sit inside `page` blocks, optionally grouped in `context`
blocks. A second kind of document holds reusable `fragment`
declarations that a probe imports.

```kdl
probe "sign-in" {
    class full
    base "http://127.0.0.1:${port}"
    param port 8787
    param email "member@example.test"
    timeout step-ms=10000 run-ms=120000
    guard console=fail page-error=fail
    import "fragments/auth.kdl" as=auth
    context member {
        page {
            goto "/sign-in"
            fill "label=Email" "${email}"
            click "role=button[name=\"Send code\"]"
            wait "label=One-time code" visible
            text "role=status" as=notice
            expect "${notice}" starts-with "If the address" label="no account oracle"
            include auth.accept-terms
        }
    }
}
```

```kdl
// fragments/auth.kdl
fragment accept-terms {
    click "role=checkbox[name=\"I accept the terms\"]"
    expect-focused within="css=form" label="focus stays in the form"
}
```

A fragment that needs a value names it, `${user}`, and declares nothing;
the `include` gives it as an input, and what the fragment captures is read
under the name of the `include`:

```kdl
include auth.sign-in as=signed {
    input user "${user}"
}
expect "${signed.greeting}" contains "${user}"
```

An `else` stands inside its `if`, after the steps of the other branch:

```kdl
if "${status}" eq "open" {
    click "css=#order"
    else {
        print "closed"
    }
}
```

Quote every URL: in KDL `//` begins a comment, so `goto http://host`
reads as `http:`, which vet refuses as `value-cut-by-comment`. A step
that takes no children takes no block either, not even an empty one or
one whose steps are all commented out; `/-{ … }` drops a block whole.

## Header items

| Item                                                  | Meaning                                                                                                                                                                                                                                                                                                                                                                                                      |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `class light\|full`                                   | the browser class; absent means full (see `browser_classes.md`)                                                                                                                                                                                                                                                                                                                                              |
| `base "<url>"`                                        | what a relative URL is joined behind, its own path kept                                                                                                                                                                                                                                                                                                                                                                     |
| `root "<dir>"`                                        | the document root, when `--root` is not given                                                                                                                                                                                                                                                                                                                                                                |
| `param <name> [<default>] [secret=#true]`             | a parameter the caller binds with `--set` or `--set-env`                                                                                                                                                                                                                                                                                                                                                                  |
| `import "<path>" as=<alias>`                          | a fragment file, relative to the document root                                                                                                                                                                                                                                                                                                                                                               |
| `timeout step-ms= run-ms=`                            | per-step and whole-run time limits; `step-ms` replaces the 30 s default of every browser, `http` and `fetch` step that sets no `timeout-ms` of its own (a `download` gives a file on its way longer; audit and provider steps keep their own bounds, and `eval` stays capped at 5 s); `run-ms` is armed when the run's lease is granted — the queue wait never consumes it — and its expiry ends the run `run-timeout` (exit 4)                           |
| `wait-cap <ms> reason="…"`                            | raises the duration-wait cap from 1000 ms, to at most 5000 ms                                                                                                                                                                                                                                                                                                                                                |
| `purpose extract reason="…"`                          | a document of captures, with a mandatory `reason=`: it needs at least one required capture site (a content read with `as=`, a `download`, a `screenshot as=`, an `http save-body=#true`, none `optional`; `console`, `stability`, `cookies` and `storage` never count) instead of a check, or vet refuses it `extract-no-capture`; `check` is the explicit default and needs no reason (see `exit_codes.md`) |
| `forbid eval\|duration-waits\|optional`               | turns those constructs into refusals for this document                                                                                                                                                                                                                                                                                                                                                       |
| `guard console= page-error= csp-violation= external=` | background tripwires (`fail`, `warn`, `off`; `external` is `block`, `record` or `allow`)                                                                                                                                                                                                                                                                                                                     |
| `har #true`                                           | opt-in capture of the run's browser network traffic as one HAR file in the run tree's `net/`; off unless written, refused at vet under an engine that cannot observe network events, and the captured bytes are redacted through the secret funnel like every text artifact. A redirect is an entry of its own. A header that signs in (a cookie, or any name with auth, token, key, secret, session, csrf, passw, credential, jwt or signature in it) keeps its name and reads `[withheld]`; the cookies a browser itself adds or stores may be told of in no entry; addresses are kept whole, a token in one included                                                                                                                                  |
| `allow-hosts "<host>"...`                            | the hosts every request of the run's pages may go to (see below); any other request is failed before it is sent |
| `capture-storage inline\|artifacts [min-bytes=<n>]`   | where a capture's value goes: `inline` (the default) keeps it in the records; `artifacts` saves each saveable read of at least `min-bytes` bytes (default 4096, 0 to 1048576) as a file under `captures/`; an explicit `save=` on a read always wins; `min-bytes` outside its range is refused `capture-storage-min-bytes` |
| `reserve memory-mib= cores=`                          | raises the lease reservation above the class default (never lowers it)                                                                                                                                                                                                                                                                                                                                       |
| `serve "<dir>" as=<var>`                              | serves a static directory for the run on a port webprobe chooses                                                                                                                                                                                                                                                                                                                                             |
| `serve command="<exe>" [health="<path>"] as=<var>`    | spawns an executable under the document root instead: env-cleared behind the provider allowlist, the derived port injected as `WEBPROBE_SERVE_PORT`, killed when the run ends; `health=` polls a path until it answers 2xx (bounded, the first-healthy duration recorded) — a command that dies or never turns healthy ends the run as infrastructure exit 4, with the last of what it wrote to stderr                                                 |

`console=fail` trips on what the page writes with `console.error`, and on
a `console.assert` that fails. A
script or picture that fails to load is the browser's own line and not
the page's: the guard passes it over, and a `console` read holds it with
its address on the full class. The light engine writes no such line. On
the full class the guards and a `console` read hear the page's frames, of
another site too, and its workers; on light, firefox and webkit only the
page itself. Of a shared or a service worker only `external` hears. `page-error`
trips on what no script caught: an error the page handles itself, a
`window.onerror` that returns true or a listener that calls
`preventDefault()` included, is none to the browser. A named page
the run has left is heard until its context closes. Past 50 of one kind at
one step, a guard gives the number of the rest in one line; a `console`
read holds them all. Of a long message the output shows the first 512
bytes.

`console as=lines` reads the lines written so far, each a text such as
`error: order failed 500`: its level, then its values as a console shows
them, an object by its kind alone. `level=error` and `pattern="failed"`, a text in it,
keep some of them, and a line has no fields (`${lines[0]}`).

`allow-hosts` names the only hosts a page of the run may send a
request to: a host (`en.wikipedia.org`), a host with one more label
(`*.wikimedia.org`), `localhost` or an IPv4 address, each with an
optional `:port` (without one, http's 80 and https's 443), or an
origin (`http://127.0.0.1:8080`, one trailing `/` allowed, so a
`serve` binding or the base can be named as `"${site}"`). An entry is
a template; written literally it is checked at vet, rendered at run
time, and more than 64 entries, a path, a query, a user, a scheme other
than http or https, or `*.` in an origin are refused
`allow-hosts-pattern`. An entry rendered from a value the caller
supplies is as wide as that value: keep entries literal, or bound
from a `serve`, where the caller is not trusted.

It is enforced twice:

- **The router** judges every request the page's Fetch domain pauses,
  redirect hops included, and fails one to another host before it is
  sent (`BlockedByClient`). A refused document request is a `FAIL` on
  `guard/allow-hosts` naming its origin; refused subresources are
  one warning with their count. A `goto`, `reload`, `back` or
  `forward` whose own request, or a
  redirect of it, was refused also fails `host-refused` (exit 3),
  naming the host, and the verdict is not retryable: the same
  navigation is refused every time. A refusal names the origin alone,
  never the path or query, which may carry what a page tried to send.
- **The network**, on the full class: every browser context opened
  under the list takes a proxy that goes nowhere (a loopback listener
  of webprobe's own that drops each connection), bypassed only for the
  allowed hosts on their ports and never for loopback by default. What
  the router never sees (a WebSocket, a preconnect, a worker's or a
  service worker's request, a cross-site frame, a popup) then fails at
  the network, and no name outside the list is resolved. Service
  workers never answer the page under the list.

`data:`, `blob:` and `about:` URLs are always allowed. Unlike
`guard external=block`, which judges a request after it was made and
widens with each navigation, the list is fixed for the run. Under the
`firefox` and `webkit` engines, which route no requests, a document
with `allow-hosts` is refused at vet.

What it does not cover: on the light class, and beside a `proxy` the
document declares (whose place the network proxy would take), the
router alone guards, so a request it never sees is not stopped;
WebRTC's UDP, which takes no proxy, on either class; a name in the
list that resolves to a private address (the list judges names, not
addresses); and what an allowed host fetches or proxies itself. A
window the page opens that no `popup` block wraps is kept by the network
alone: a refused request of its own, its document included, fails no
check, and where it has an address of its own prints no
`guard/allow-hosts` line. At
the network the list is a little wider than at the router, for the
requests the router never sees: a bypass rule takes `*.` at any depth
(`*.a.test` also admits `b.c.a.test`) and any scheme on its port (an
origin `http://h:8080` admits `https://h:8080` and `ws://h:8080`). A
refusal names the refused host, and a host's labels can carry data a
page chose. A persistent profile's context is the browser's own, which
takes no proxy, so on the full class `allow-hosts` refuses to open it.

In a session, a segment may lead with `allow-hosts` (before any step,
or it is refused). The first command since the init or the last
`reset` fixes the session's list, or its absence; a later command
that names none runs under it, and one that names another list, or
names one after a command ran without, is refused `invalid` until a
`reset`. A session whose init ignores certificate errors opens its
page before any command, so `allow-hosts` is refused there.

A `serve` names exactly one of `dir` and `command`; `health=` and
`csp=` belong to the form that can use them (`health=` to the command
form, `csp=` to the directory form) and are refused otherwise.

`let`, `const-from`, `read-file`, `glob`, `env`, `secret` and
`provider` may also appear in the header; they bind values before the
first page. The host
reads (`const-from`, `read-file`, `glob`) are read by vet before the
lease wherever they stand, as are the files `upload`, `body-file` and
`init-script file=` deliver, so their paths may use only params, plain
`let` values and matrix axes; see `cli_invocation.md` for the refusals.

## Contexts and pages

A `context` owns the cookie jar, storage and context options. Several
pages in one context share the jar, and `http` requests use it too. A
bare `page` gets an implicit context of its own — two bare pages share no
cookie and no storage — so a page written beside a
`context` never sees that context's options, init scripts or cookies:
put the page inside it. A `context` that opens no `page` or `http` is
refused at vet (`context-opens-nothing`, exit 2); a session segment is
exempt, because its named contexts persist for later segments to open
pages in. Context options include the
client-certificate and browser-profile forms: `client-cert`,
`persistent-profile`, `extension`, `force-extension`,
`service-workers` and
`ignore-https-errors`; the pass-through opt-ins `identity` and `proxy`
(below) are context options too. Teardown runs whatever the outcome.

An anonymous `page` closes at its block's end, and the next one is new
and blank: a `count`, `list` or `wait … hidden` that finds nothing on a
page no address was opened on ends `locator-zero`. A `page "name"` stays open:
a later `page "name"` in the same context comes back to it as it was left,
whatever page was open between, until `close-page "name"` or the context's
end.

A jar can be carried between runs as a file under the document root.
Inside a page `cookies` returns those the page's own address sends, or
with `url=` that address's; once the page has closed, in its context
block, it returns the context's whole jar.
`cookies save="jar.json"` writes every cookie the read returns, with
its domain, path, flags and expiry, to that file (mode 0600; its
directory is created), and `load-cookies "jar.json"` writes each cookie
of such a file into the context's jar, a host-only cookie by its URL
and a domain cookie by its domain. A cookie its site gave no name
(`Set-Cookie: token`) is left out, which a `flow` line says. The file is
one JSON object:

```json
{"format": "webprobe-cookie-jar/1",
 "saved_at": "2026-12-08T12:00:00Z",
 "urls": ["https://app.example.test/home"],
 "cookies": [{"name": "sid", "value": "…", "domain": "app.example.test", "path": "/",
              "expires": 1795622527.1, "secure": true, "http_only": true, "same_site": "Lax"}]}
```

`expires` is seconds since the epoch, `null` for a session cookie.
`saved_at` (RFC 3339 UTC) and `urls` (the context's page URLs at the
save, each without userinfo, query and fragment) are written by `save`
and optional on a jar: `load-cookies` ignores them and still accepts a
jar without them. The save records the file as a `cookie-jar` artifact
whose `jar_sha256` is the file's digest (equal to its `sha256`). The
file's JSON Schema is `contracts/webprobe-cookie-jar-1.schema.json`.
`load-cookies` reads its file before the lease like the other host
reads, so a file that is missing or is no jar is refused at vet
(`host-file-missing`, `host-read-unmatched`), and a run cannot load a
jar it saves itself: saving and loading are two runs. The file holds
the values unredacted, because the document asked for them; mark the
read `secret=#true` so they stay out of every record, and interpolate
nothing from it but a list's `.count` or an HTTP answer's `.status`,
which are no secret: any other derived value becomes a
secret form too, however short, and is scrubbed wherever its bytes
stand. Both paths stay under the root (`path-escapes-root`).

Every context of a run shares one browser process, so the
process-wide options — `persistent-profile`, `extension`,
`force-extension`, `client-cert`, `ignore-https-errors` and `proxy` — must be
written identically in each context, implicit ones included; a run
whose contexts differ is refused at vet (`process-option-mismatch`,
exit 2). A contrast between two stances, such as a client certificate
against none, is two runs, one document each:

```kdl
probe "with-cert" {
    context device {
        client-cert "https://device.example.test" cert-file="certs/client.pem" key-file="certs/client.key"
        page {
            goto "https://device.example.test/"
            title as=t
            expect "${t}" contains "Device"
        }
    }
}
```

```kdl
probe "self-signed" {
    context insecure {
        ignore-https-errors #true
        page {
            goto "https://self-signed.example.test/"
            url as=u
            expect "${u}" starts-with "https://self-signed"
        }
    }
}
```

### Identity, proxy and tokens

webprobe passes these through and judges none of them: which identity
to present and which proxy to use are the author's choice. Each is
opt-in and declared in the document, and a run that cannot carry one is
refused rather than run without it. A challenge page is passed only with
a declared `proxy`: without one the navigation fails, and the message
says why (`cli_invocation.md`).

`identity user-agent="…" accept-language="…"` is a context option; at
least one property is required. It is sent with
`Emulation.setUserAgentOverride` on every page of the context, popups
included, and on every dedicated, shared and service worker of the
context, each held at its start until the override is set, so a worker's own
requests carry it too; a worker that refuses the override is closed.
Some things keep the browser's own user agent and language on chromium: the
request for a service worker's script, which goes out before there is a worker
to tell (`service-workers="block"` keeps a page from having one); what a page
asks for as it is left or closed; the WebSocket handshake of a shared or a
service worker; a window no `popup` block took; `<link rel=prerender>`; what a
`PaymentRequest` asks its payment method for; a report (see below); and the
language of the question a worker's request to another origin is preceded by
(its CORS preflight).
`navigator.userAgent` read inside a shared or a service worker is the
browser's too, while `navigator.language` and the worker's requests follow the
identity. A property left out
stays the browser's own: a context that writes only `accept-language`
sends the browser's own user agent beside it. Two contexts may declare
different identities. Each value is one header line (no control
character, at most 1024 bytes); an empty or malformed one, a second
`identity` in one context, or none of the two properties is refused
`identity-invalid`. The identity each context declared is recorded in
`run.json` as `identity` (context name, `user_agent`, `accept_language`;
`null` for a property the browser's own stands in for). The default
identity is the browser's own, and `extra-headers` cannot replace
`User-Agent` reliably, which is why this is its own option. Under
`--engine firefox|webkit` the capability is not declared and the
document is refused `engine-lacks-capability`.

Under `class light` the identity covers pages: lightpanda announces no
worker target and runs no worker script, and opens no popup target, so
a page is all there is. A context's identity ends with the context; the
next context starts from the browser's own. Lightpanda answers an
override it ignores as if it had applied it, so the driver reads the
page's `navigator.userAgent` and `navigator.language` back after
setting it: an agent other than the one sent, or a language other than
the first tag of `accept-language=`, fails the run (exit 4) before the
page's first document, never a run under the browser's own identity. A
`user-agent=` naming `Mozilla`, in any case, is one lightpanda forbids
and ignores, so it is refused before the lease
(`identity-impersonation-under-light`). A context that writes only
`accept-language` sends lightpanda's own agent, as its pages read it
(`Lightpanda/1.0`), not the chromium agent its version proof names.

```kdl
context {
    identity user-agent="Acme-Crawler/1.0 (+https://acme.example/bot)" accept-language="en-GB,en;q=0.8"
    page { goto "https://target.example/" }
}
```

`proxy "http://host:port" bypass="…" credentials="${NAME}"` is a
process-wide option beside `ignore-https-errors`: written identically in
every context (`process-option-mismatch` otherwise) and refused in a
session segment, whose browser is already launched
(`proxy-invalid`). The url is `http://host:port` or `https://host:port`
with an explicit port and nothing after it; any other scheme, SOCKS
included, is refused `proxy-invalid`. `bypass=` lists the hosts that go
direct, separated by `;` or `,` (`*.internal.test;10.0.0.0/8`), and
hostnames the run maps with `--map-host`, `*.localhost` and loopback
never use the proxy: webprobe adds them to the bypass list, so a mapped
name is resolved by the run's own rules and never by the proxy. Firefox
and webkit are refused `engine-lacks-capability`.

Under `class light` the proxy is lightpanda's `--http-proxy`, one per
run (light runs one browser per run). Only `http://host:port` is
accepted: no recorded probe has lightpanda reach an `https://` proxy
(its option is `--http-proxy`), so one is refused `proxy-invalid`. The bypass goes to the browser's libcurl as
`NO_PROXY`, set in its environment beside `localhost`, `.localhost`,
`127.0.0.0/8` and `::1`, which are always direct (`--map-host` is
refused under light, so no mapped name reaches it). libcurl matches a
name as a domain suffix, so on light an entry `example.test` also sends
`www.example.test` direct, and `*.example.test` (passed as
`.example.test`) also sends `example.test` itself direct. Hostnames,
`*.domain`, `.domain`, `*`, IPv4 and IPv6 addresses (bracketed or not)
and their CIDR ranges are accepted; an entry with a scheme or a port, a
chromium rule such as `<local>`, or any other wildcard is refused
`proxy-invalid`, since libcurl would not match it. The proxy reaches the browser alone: `http`
steps keep their own host-side transport and its environment settings,
and a document with a `lighthouse` step, whose browser webprobe does not
launch, is refused `proxy-invalid` beside a proxy.

A proxy credential is never written in the document. `credentials=`
names, as exactly `${NAME}`, a header `param` marked `secret=#true`
whose value is `user:password`; the caller binds it with
`--set-env NAME=VAR` (the value of the environment variable `VAR`,
read once at startup, `user:password`), and a missing or malformed value
is a usage error (exit 6) before any lease. Prefer `--set-env` to
`--set NAME=user:password`: a `--set` value is on webprobe's command
line, which other local users can read in the process list
(`/proc/<pid>/cmdline`), while an environment variable is not, and
webprobe launches the browser and every child with a cleared
environment, so the variable reaches nothing else. Userinfo in the url, a literal
`credentials=` or a reference to anything but a secret param is refused
`proxy-credentials-literal`. The credential is not on the browser's
command line (chromium ignores userinfo, lightpanda's userinfo and
`--proxy-bearer-token` forms are never used, and an argv is readable by
the whole host): it is bound as a secret, so every record, event and the
leak scan redact it, and the driver hands it to the browser only as the
answer to the proxy's own authentication challenge
(`Fetch.authRequired`, answered once per request, only for a challenge
from the proxy, never for a server's). `run.json` records the proxy
without it: `proxy.url`, `proxy.bypass` and `proxy.authenticated`, the
bypass as the document wrote it; the launch's `argv` in `run.json`
carries the proxy address (`--proxy-server=` and `--proxy-bypass-list=`
on chromium, `--http-proxy` on light, whose `NO_PROXY` is derived from
the bypass as above).

```kdl
probe "through-proxy" {
    param proxy-login secret=#true
    context {
        proxy "http://egress.example:3128" bypass="*.internal.example" credentials="${proxy-login}"
        page { goto "https://target.example/" }
    }
}
```

Tokens a site expects are sent with `extra-headers`, whose values may
interpolate a secret: `extra-headers { header "Authorization" "Bearer
${token}" }` beside `param token secret=#true`, bound with `--set-env token=VAR`
(not `--set`, whose value is visible in the process list). The
value reaches the browser only; the step records the header count and
every record and event redacts the token.

The headers go with every request of the context's pages, to whatever host:
a third party's script or picture is sent the token too, and so is what a
request is redirected to. Send one only to a page that asks no strangers, or
keep the browser to your own hosts with `allow-hosts`.

### Popups

A page the current page opens — `window.open`, or a `target=_blank`
link — is bound by a `popup "<name>"` block written around the step
that opens it:

```kdl
popup "help" timeout-ms=5000 {
    click "role=link[name=Help]"
    page "help" {
        text "css=h1" as=heading
    }
}
expect "${heading}" eq "Help"
```

The steps before the block's `page` run on the opener and trigger the
popup. The popup is bound as page `help` of the opener's own context —
it shares the opener's jar — and the nested `page "help"` runs its
steps there; the opener is the current page again after it. A trigger
that opens no popup within the block's bound, or one whose page has not
loaded by then, fails `step-timeout` (exit 3); one whose page could not be
loaded at all fails `navigation-failed`. A click whose window only saves a file opens no
page to bind: wrap it in a `download` instead. Such a window, once it
has closed, is judged under `external=block` by the file's address, not
by the redirects on the way. A window the opener writes
into, with no address of its own, is bound once what was written has
stood still for a second. The popup closes at the block's end whatever
the outcome, so nothing leaks into the steps after it. The nested `page` carries the
block's name (`popup-page-name`), and that name may not also name
another page of the document (`popup-name-taken`); both are refused at
vet.

A Ctrl-click on a link opens a new tab, which the browser itself
creates and which names no opener. The block binds it too: a page that
appears in the opener's context while the block is armed is the block's
popup. Write the click with its modifier,

```kdl
popup "tab" {
    click "css=a#docs" {
        modifiers "Control"
    }
    page "tab" {
        url as=tab-url
    }
}
```

A click's `modifiers` name the keys held for it: a bare `Control`,
`Shift`, `Alt` or `Meta`, or several joined with `+` (`Meta+Shift`);
they reach the page's own click event as `ctrlKey`, `metaKey`,
`shiftKey` and `altKey`. Modifiers are full-only (see
`browser_classes.md`).

On Linux and Windows chromium a held Ctrl opens the tab (and a held
Shift opens a window, bound the same way); a held Meta opens one only
where Meta is the platform's command key, so a Meta-click is not a way
to open a tab on Linux.

The popup is attached paused, before its first document loads, so its
context's setup — `init-script`, `route`, `extra-headers`, viewport,
`service-workers block`, `ignore-https-errors` — and its guards hold
from that first document on, as they do for any page the context opens.
A popup no block wraps is closed as soon as it is seen and recorded as a
`guard/popup` warning. Popups are full-only (see `browser_classes.md`).

## Steps

| Group         | Steps                                                                                                                                                                                       |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Navigation    | `goto`, `reload`, `back`, `forward`                                                                                                                                                         |
| Interaction   | `click`, `fill`, `press`, `hover`, `focus`, `blur`, `check`, `uncheck`, `select`, `upload`, `scroll`, `tap`, `wheel`, `mouse-path`                                                          |
| Page setup    | `viewport`, `emulate`, `remove`, `hide`, `set-attr`, `remove-attr`, `set-cookie`, `load-cookies`, `clear-cookies`, `extra-headers`, `route`                                                 |
| Waits         | `wait <locator> <state>`, `wait-load`, `wait-text`, `wait-network-idle quiet-ms=`, `wait-animations-settled`, `wait-fonts`, `wait-url`, `retry-until`, `wait-at-least <ms> reason="…"`                   |
| Reads         | `url`, `title`, `text`, `attr`, `html`, `value`, `count`, `list`, `style`, `box`, `overflow-x`, `natural`, `hit-test`, `cookies`, `storage`, `console`, `cls`, `stability-arm`, `stability` |
| Audits        | `axe [<scope>] tags=`, `lighthouse <url> categories= threshold=`                                                                                                                            |
| Checks        | `expect`, `expect-fields`, `expect-focused`, `expect-ordered`, `expect-same-set`, `expect-all-matches`, `expect-no-request`                                                                |
| Evidence      | `screenshot` (optionally `animations=disabled`), `pixels`, `download`, `popup`                                                                                                              |
| Network       | `http`, `fetch`, `response`, `navigation`                                                                                                                                                               |
| Values        | `let`, `set`, `const-from`, `read-file`, `glob`, `env`, `secret`, `provider`                                                                                                                          |
| Control       | `if` / `else`, `each … limit=`, `repeat <n>` with `until`, `matrix` with `axis`, `group`, `in-frame`, `include`, `print`                                                                    |
| Opaque script | `eval`, `init-script`                                                                                                                                                                       |

No step but a wait waits for its element: a `click`, `fill` or read whose
locator matches nothing at that moment is `locator-zero` at once, whatever
its `timeout-ms`. On a page that draws itself after its load, put `wait
<locator> visible` before it.

Wait states are `visible`, `hidden`, `attached`, `detached`, `enabled`,
`disabled`, `focused`, `not-focused` and `stable`. Every wait is bound
by a condition except `wait-at-least`, which needs a reason, is capped
(1000 ms unless `wait-cap` raises it) and is counted as an elision.

`goto` returns when the page's `load` event fires and fails on an error
status (HTTP 4xx/5xx) under both classes and every engine — `navigation-failed`, exit 3 —
so no later read ever answers an error page's content. On the
full class a page that sends itself on to a file or a 204 before its
`load` ends the `goto` as `step-timeout`: click a link to it inside a
`download` instead. `reload`, `back`
and `forward` judge the document they land on the same way. The rule holds
for an error page with a body of its own, such as a site's styled 404 or a
proxy's block page, as much as for an empty answer: the status of the
document the navigation landed on is read after the load, and an http(s)
document whose status cannot be observed fails the same way. A step that
acts — a `click`, a `press`, a sent form — fails `navigation-failed` too
where the page it opens cannot be loaded at all (no server, no such name,
an error status with no body), unless the run's own route or guard
refused the address. A page such a step opens that does load is not judged
by its status, a 404 among them: check what it shows. On firefox and
webkit a `click` or `press` follows the page it opens for 5 s and a read
waits on for it within its own bound; an error status with no body is
judged on chromium only. Three limits of the engines: webkit says nothing that ties a
refused port (`http://127.0.0.1:9/`) to the page, so the old page stays and
is read; webkit can tell of a
name that does not resolve after those 5 s, when a read behind the click
still fails but a click that is the last step has passed; and firefox
tries a server that resets the connection again, so one that resets after
some seconds passes the click the same way. Put a read behind a click
whose page matters. A dialog a step raises is answered on every browser
(`alert` and `beforeunload` taken, `confirm` and `prompt` told no). A page that sends
itself on to an address that does not load fails the `goto` it happens
under, and any read after it, `url` and `wait-url` among them: the browser's own error page is never read as
the site's. A document that starts to arrive and breaks off is different:
full shows what came, and after a redirect of the page's own it is read as
it stands. A link inside a frame that does so fails only the next step
that enters the frame.

`wait-network-idle quiet-ms=<ms>` holds once no request has been in
flight for the quiet window, however short; a page that asks again
sooner than that, or whose script leaves an answer's body unread on
full, never goes idle, and the reason names an address. What a frame of another site or a
worker loads is not waited for. A live site often keeps one connection
open for good — a long poll, an event stream, a presence socket — and
then never goes idle; `max-inflight=<n>` lets that many requests stay
open through the window (`wait-network-idle quiet-ms=800
max-inflight=2`). Prefer waiting on the element you are about to read
where there is one.

`scroll` moves its target, or the window when it names none. With
`to=top` or `to=bottom` it moves the target's own content to that end;
with `x=` and `y=` it scrolls the target by that many pixels (full
only). Light has no layout to scroll: the page hears no `scroll` event
and a list that loads more loads nothing, which the run declares as
`scroll-lazy-load-on-light`. A `scroll` that names a target and neither brings the target
into view, centred where the page can scroll that far:

```kdl
scroll "testid=load-more-sentinel"      // into view
scroll "css=.chat-log" to=bottom        // the container's own content
scroll to=bottom                        // the window
```

An infinite list loads its next page when its sentinel comes into
view, and the sentinel moves below the fold again once the page has
grown, so scroll it in a `repeat` until the list says it has ended,
with a condition wait in each pass:

```kdl
repeat 10 {
    scroll "testid=load-more-sentinel"
    wait-network-idle quiet-ms=400
    count "text=\"End of list\"" as=ended
    until "${ended}" eq 1
}
```

A page that sets no `viewport` runs at the browser's own default
window, which is narrow on full: the managed chromium opens at about
780 × 437 CSS pixels, below the width where many sites switch to their
mobile layout. A desktop journey that does not set its width tests the
mobile layout without saying so. Write a `viewport` step, such as
`viewport 1280 800`, before the first `goto` of every page whose layout
matters, or drive the widths from a `matrix` (see the testing
profile's `viewport_matrices.md`).

`init-script "<js>" reason="…"` (or `file=`) is a context's, not a page's:
it runs in every page of the context before the page's own scripts.

`http <METHOD> <url> as=<var>` binds `status`, `url`, `body`,
`headers` (lower-case names), `bytes` (the body's length) and
`head-hex` (its first 64 bytes as lower-case hex, for a signature
check); `capture=#true` captures an answer outside 2xx instead of
failing `http-failed`. No `Content-Encoding` is decoded. A body that is not UTF-8, a compressed
one among them, binds no `body`, so
reading it is an unset reference, and `save-body=#true` refuses it
(`http-failed`): `fetch` keeps bytes. The step follows at most five
redirects; `redirect=manual` binds the first answer instead, so a 301
is told from a 302 and `${r.headers.location}` reads where it points.
As in a `fetch`, `Authorization` and `Cookie` follow a redirect within the
site alone, and any other header you declare to the same origin alone.
`body=` is what the request sends, and a `header` child each header:

```kdl
http POST "/api/orders" as=made body=#"{"sku": "a1", "count": 2}"# {
    header "Content-Type" "application/json"
}
expect "${made.status}" eq 201
```

A body that parses as JSON is also
bound as `json`, so its fields read as `${account.json.user.name}` or
`${account.json.roles[0]}`; a non-JSON body leaves `json` unbound, and a
field read of it is an error. `save-body=#true` writes the body to the
run tree as `net/http-NNNN.body`, a declared artifact with its digest,
passed through the same secret redaction as every text artifact — only
secrets bound before the step are masked, so declare them first. A body
that cannot be redacted or written fails the run (exit 4). The save is
off unless written, and vet refuses it on a `secret=#true` request
(`secret-body-saved`). The step's `timeout-ms` (else `timeout step-ms`,
else 30 s) is one bound for the whole request — the connection, the
wait for the answer's head and its body — so an origin that accepts the
request and never answers fails `http-failed` at the bound.

`route <pattern> abort|fulfill|continue` intercepts the context's
requests whose whole URL the glob matches: `**/api/save`, or
`https://shop.example/api/save`; a pattern no address can match (`/api/save`,
`*/api/save`) is refused `pattern-invalid`, here and in `response`,
`navigation` and `expect-no-request`, and one without a `*` at its end
leaves out a request with a query. A `*` stops at `/`, in the query
too: `**/collect**` matches `/collect?dl=https://…`, which `**/collect*`
does not. `fulfill` answers with
`status=` (200 when absent), `content-type=` and a body from
`body-file=` (read before the lease) or `body=` (inline, a template),
at most one of the two; `method=` limits the rule to one method. To a
request of another origin it answers as a server that lets the page read
it (`Access-Control-Allow-Origin`), so a mock does not show that the real
one does. The
latest rule that matches a request wins, so a later `route` for the
same pattern replaces an earlier answer, and one page can step an
endpoint through several mocked outcomes. A context with a `route` keeps
service workers from answering its pages, since an answer of theirs is none
of the rule's; `service-workers allow` leaves them in, and their
requests to the server. A frame of another site is
routed as the page is, and has its identity, its init scripts, its
`emulate` and its service-worker stance too; only the context's
`extra-headers`, which may carry a token, go no further than the frame's
own document. On chromium a `route` also holds what shared and service
workers ask for, their scripts included, what a page or a frame, of another
site too, asks for as it is left or closed (a beacon, a `keepalive` fetch),
and what a window asks for that no `popup` block took; with
`service-workers "allow"` its service workers are let be. Three things no route
can hold there: a WebSocket, a WebTransport, and a page that speculation rules
load ahead. One that the latest matching rule was to `abort` or `fulfill` is
sent, and fails the run as `guard/route` (exit 1), which names it: keep it
from its host with `allow-hosts`, or let it through with a later
`route "<its address>" continue`. A WebSocket that a page opens at the very
moment it is left may go out untold, and so may one, or a page loaded ahead,
of a window no `popup` block took: `guard/popup` names the window alone. In a
session with several contexts, a frame in such a window may be answered by the
rules of the context whose page opened last. A report the browser sends for a page
(`Reporting-Endpoints`, a content security policy's `report-to`) goes past
`route`, `external=block` and `expect-no-request` unheard, and so does WebRTC;
`allow-hosts` keeps the report from another host. The reports a site asks for on
its network (`NEL`) are not sent, but in an attached browser. A very large
upload (tens of MB) may never be sent while requests are held, as `route`,
`external=block`, `allow-hosts` and `expect-no-request` do for a moment with
those they are about: test such an upload without them. In an attached browser no shared or service
worker is routed or heard. What a context is given (`route`, `extra-headers`,
`viewport`, `emulate text-zoom=`) holds for every page of it, those
already open beside the current one too; the rest of `emulate` is the
current page's own, or, written in a `context` before its first page,
that of every page the context opens from then on. A later step adds to
what an earlier one emulates and changes only what it names. Where a page
goes to another document by itself, by a link or a script, the text zoom is
given to that one before the next step, which fails where it cannot be.

A `screenshot` taken as the page goes to another document shows the one it
goes to, with its masks and its animations held anew. A page that never
stops going on ends the step `page-gone`, unless the picture is of a page or
window as it stands, with neither `mask` nor `animations=disabled`: then any
that came is taken.

A page that closes itself at a `click`, a `press` or a `tap` got it, so the
step passes. One that closes before the last of several ends it `page-gone`.

`response "<pattern>" as=<name> [method=<M>] { <steps> }` binds the first
matching answer to a request its steps cause: `status`, `url`, `headers`,
`body` and, where the body parses, `json`. An answer whose body the
browser could not give (one it dropped, one cut
off) binds the rest without `body`, and the line says why. So does one
whose body never ends: on full that is also one no script of the page reads
(`fetch(…).then(r => r.ok)`), which the step waits out, so give it a short
`timeout-ms` there. An answer another origin's CORS rules keep from the
page is told of as no answer, and the step ends `response-unmatched`. A
block's `timeout-ms` holds the steps inside it too, so a `click` there
never waits longer than the block would, and then counts the block's own
wait. The question a
browser asks another origin before a request (`OPTIONS`) is passed over
unless `method="OPTIONS"` asks for it. A redirect is an answer too: the
303 to a sign-in form binds with its `status` and `headers` (`location`),
and an empty body.

A pattern is held against the address as the server is asked for it,
without its `#` part, in every step that takes one.

`fetch <url> as=<var>` is for a caller that wants the file and not a
reading: a GET whose body is streamed to the run tree as
`net/fetch-NNNN.body`, byte for byte as served. The file is never
decoded, rewritten, redacted or scanned for secrets — redaction
covers streams and records, never this file — and the name binds the
file's facts, never its bytes: `${file.status}`, `${file.url}`,
`${file.path}`, `${file.rel}`, `${file.sha256}`, `${file.bytes}`,
`${file.framing}` (`content-length`, `chunked` or `close-delimited`: how
the answer's body ends), `${file.head-hex}` (the file's first 64 bytes
as lower-case hex), `${file.content-type}` when the answer names one,
and `${file.headers.<name>}`. The step's record in `result.json`
and its line in `captures.ndjson` carry the same `rel`, `sha256` and
`bytes`. Only a 200 answer that is whole becomes a file: any other
status fails `http-failed` (a 204 has no body to be a file and a 206 is
not the whole of one), a body past the ceiling — refused by its
declared `Content-Length` before a byte is read, or cut as it streams —
is `fetch-too-large`, a connection that ends, or a body that stops at
another count than it declared, is `fetch-incomplete` (each exit 3),
and nothing is left behind but the failure record. `max-bytes=` lowers
or raises the ceiling from its default of 128 MiB, to at most 1 GiB
(`fetch-max-bytes-range`). A body the server delimits only by closing
its connection cannot be told whole from cut: it is saved, and the
step's record says its length is not verified. `timeout-ms` is one
bound for the whole exchange — the connection, the wait for the
answer's head and the body — and `timeout run-ms` holds through it too,
so an origin that never answers ends the step, never the run's caller.
The step shares the context's jar and takes `header` children as `http`
does. It follows five redirects itself, and decides per hop what may
leave the URL the document named. A hop is judged by its origin — scheme,
host and port, a port the scheme's default when the URL names none. The
jar's cookies and `Authorization` follow a redirect to the same origin,
or to a subdomain of its host on its scheme and port; the other `header`
children follow one to the same origin only; and nothing follows one to
another origin — the record names what a redirect dropped. A change of
port is another origin. So is a step up from `http` to `https` on the
same host and port: the document named one origin, and a service on
another is not the party it named — a document that means the `https`
address names it. A step down is another origin for the same reason and
the further one that it would put what follows in the open.

On the full class `click`, `check`, `uncheck`, `hover` and `tap` act at
the middle of the element, scrolled into view first; one without a box of
its own (`display: contents`) at the first part inside it that has one. An
element that is
not laid out (`display: none`) has no such point, nor does one that lies
outside the window and does not scroll into it, as the button of a fixed
dialog taller than the window, which a larger `viewport` reaches. A
`click` or `tap` waits for either to change, as below, before it ends as
`hit-test-empty`; the rest end so at once.

A `click` or `tap` is made only where a person could make it. Where the
element is disabled, not shown, inert, behind an open modal dialog or
covered by another (in its own document or over the frame it is in),
the step waits for that to pass, 5 seconds at most
and never past its own `timeout-ms`, so a spinner that clears or a button
that comes alive costs nothing. Then it ends as `action-no-effect`
(exit 3) and no click is made, so nothing else takes it in the target's
place (`div#banner lies over css=#save: a person could not click it, so
no click was made`). Under something that stays put, as a sticky header,
the element is first tried in the middle, at the bottom and at the top of
the window. One that is still moving, as in a drawer that slides in, is
clicked once two looks in a row find it at one point, and as it goes
where it never rests.
One made in the first moments of a view transition, before the browser
shows any animation of it (webkit, with a named element), can still be
lost. An element around the target that gets the click, as
around a child with `pointer-events: none`, is no cover: the click is
made and the step names it. The light class has no geometry, so it knows
no cover, only the rest. Where the page asks a `confirm` or a `prompt`,
which is answered no, the step says that too.

A `click`, `tap`, `check`, `uncheck`, `select` or `press` that opens
another page in place of this one ends once that page's document is
there, on the light class and chromium, so the next step reads the new
page. It waits for what the action itself starts: a link, a sent form, a
script that sets `location`. Where the server has not answered within the
step's bound the action still ends `ok`, says so, and the next step meets
the wait: a read waits there for the whole document, so that half of one
never answers. Where the page first does something of its
own, as a `fetch` before it moves on, wait for what the next page shows
(`wait-url`, `wait-text`). On firefox and webkit always do. On the light
class the page left behind can still be read until the next one answers:
after a click that says `the page it opens has not come`, wait for the
next page before a read.

A click that opens a page inside a frame (in the block, or by a
`target` naming the frame) is not waited for: `wait-text` or `wait` for
what the new one shows before you read it.

A page that closes itself before a step, or goes on to another while the
step works on it, ends the step as `page-gone` (exit 3); an `eval` that
waits as the page closes runs to its bound first.

The light class has no layout, so among stacked modal dialogs it takes a
click on any of them, not only the top one. On both classes,
one that sends a form names the field that keeps the browser from
sending it (`the browser does not send its form while input[name=email]
is not valid`). A `goto` the server sends to another address says where it
`ended at`, and a locator that matches nothing once the page has gone
elsewhere says where it is. On the full class, where the page covers or replaces the target between the
press and the release, the element gets no click and the step says that
too. Firefox and webkit say none of this.

`wait-text <locator> <op> <expected>` and `wait-url <op> <expected>` take
the operators of `expect`; a wait that runs out names what it saw last:

```kdl
wait-text "css=#status" contains "Saved" timeout-ms=5000
wait-url contains "/orders/"
```

`<expected>` may be empty: `wait-text "role=alert" ne ""` waits for a
message, where `wait "role=alert" visible` holds as soon as the empty
element is on the page.

The steps whose form the tables do not show:

```kdl
viewport 1280 800                                   // width, then height
screenshot as=page scope=full                       // the whole page; `viewport` is what the window shows
screenshot as=card target="css=.card" show=path     // one element
style "css=h1" as=look { props "color" "font-size" }  // then ${look.color}, ${look.font-size}
upload "css=#file" "a.pdf" "b.pdf"                  // one or more files
tap "css=#menu"                                     // a finger's touch
wheel "css=#map" 0 120                              // over the element, by x and y pixels
mouse-path "css=#send" steps=8                      // moves the pointer to the element, no button held: nothing drags
hit-test 10 200 as=hit                              // what lies at x, y in the window
storage local as=kept                               // or `session`; a list: ${kept[0].key}, ${kept[0].value}
```

A `download` block holds the step that starts the file:

```kdl
download as=report show=path {
    click "css=#export"
}
```

A file the server names after a secret is kept as `redacted-N`, its
extension with it.

The 30 second default is for a click that brings nothing: a file on its
way is given all the time it takes, before the server answers and after. A
`timeout-ms` on the `download`, or the header's `timeout step-ms`, is held
to; so is one on a `goto` inside it, while one on a `click` bounds the
click alone. On its way is a file that a link, a frame of the page or a
tab it opened asked for, or that a script of the page began to fetch
within a second of the step (a stream of events is none). A file a script
fetches later needs a `timeout-ms`. Where a server never answers, or a tab it opened stays
empty, only `timeout-ms`, `run-ms` or an interrupt ends the wait.

`as=` binds the file's path in the run's folder, where the caller reads
it; no step reads a downloaded file (`read-file` reads before the run).
To check what is in one, ask for its address with `http GET` as well.

Chromium drops without a word what a page saves after ten files within a
second, so an eleventh `download` waits for that second to pass; a page
that starts more than ten files at once loses the rest.

Each file is kept under its own name in the run's `downloads` folder, a
second `report.pdf` as `report (1).pdf`. On the light class a link whose
server answers with an attachment leaves an empty page behind: `goto`
again before reading on. Light also keeps only the last of several files
of one name that no `download` awaited since the last one.

`value` and `attr` do not tell whether a box is ticked (`checked` is the
attribute the page was written with): count it instead, as
`count "css=input[name=sms]:checked"`.

A `fill` of an editable element (`contenteditable`, `plaintext-only` too,
or the `body` of a document in design mode) works alike on light,
chromium, firefox and webkit. The editor takes the focus, what the element
holds is selected, a mention or another part that cannot be edited with it,
and the text goes in as typed input, so the page hears `beforeinput` and
`input`. An empty value deletes what is there. Each line of the value
becomes a line of the editor, made with Shift+Enter on light and firefox,
since Enter alone sends many a message box; firefox types a key a
character. The text is then read back, for a second at most, and the step
ends `action-no-effect` where it is not there, where the old text still
stands beside it, and where the focus is not in the editor: nothing is
typed then. Blanks, letter case, curved quotes and long dashes are no
difference. A text the editor rewrote (Markdown signs it took off), one
whose lines it runs together, and one with other text or a part that cannot
be edited beside it pass, and the step says so. An editor nothing changed in
was not filled, though its old text may contain the value. As with a field, one that something
lies over is filled: the keyboard reaches it.

`check` and `uncheck` read the box before and after: a checkbox or radio
button, its label, an element that keeps its state in `aria-checked`,
`aria-pressed`, `aria-selected` or a `checked` property, or an element
with one box inside. The box is given five seconds to show the click, and
one the page replaces, or leaves, took it. A box that does not change, a disabled
one say, and an element with no box end as `action-no-effect` (exit 3).
So does a `fill` of an element that holds no text, a button say, or of
text its type refuses (`abc` in a number field; in a range, also a value
it would move to another, past `max` or off its `step`), and a `select`
of an element that offers no options. A `fill` or `select` is made only
where a person could make it: a field or select that is disabled,
read-only, not shown (`type=hidden` too), inert or behind an open modal
dialog is waited for as a `click` waits, then ends as `action-no-effect`
and keeps what it held, and so does a `select` of a disabled option
(where two match, the first one enabled is chosen). So it is on every
engine. A field that is read-only until it takes the focus is filled,
save a read-only date field on firefox, which takes no focus from a script
and ends `action-no-effect`. A field its page replaces as it takes the
focus is found again; one replaced every time ends `action-no-effect`. On
firefox and webkit a custom element that hides a date, time, colour or
range input in its open shadow root is set through its own `value` setter,
and ends `action-no-effect` where it has none or takes nothing. A custom
element whose setter keeps the value it had, or gives back none, ends
`action-no-effect`; one that makes another value of it passes, and so does
a field the page replaces on a timer after the focus, which webprobe
cannot tell from the page's own later doing: read the field back where
that matters. On firefox and webkit, text that lands nowhere (the page
moves the focus on, or cancels `beforeinput`) ends `action-no-effect`.
Firefox and webkit set a range, colour, date or time
field rather than typing into it, and end `action-no-effect` where the
field does not take the value; what the page's own handlers change after
that is the page's. A text longer than the field's `maxlength` or
shorter than its `minlength` is set, and the step says that a person
could not (the browser holds a form back only after a person's typing,
so a form a person could not send is sent). `fill` asks the page's `beforeinput` for each
character: where it cancels one, as an input mask does, chromium sets
the value all the same and the step says that a person could not, and
light ends it `action-no-effect`. A secret is not asked about. Test a
mask with `press`. `fill "css=#q" ""` clears a field.

`select "css=#country" "SE"` chooses by the option's value; `by=label`
by the text a reader sees.

What a step does not say: a window that closes itself (a payment or
sign-in window) is waited for with `wait-at-least`, since `wait` and
`retry-until` end `page-gone` with it; a `download` the server answers
5xx names no status and is not retried; `http` drops the document's own
headers on a redirect to another origin, and nothing says so; a fired
`guard …="warn"` is counted as a check site that was not executed; and a
`leak scan hit` names no value, so mark what holds it `secret=#true`.

`cls`, `stability-arm` and `stability` are full-class reads of the page's
movement. `cls` and `stability` let the page draw a frame first, so what
moved just before them is counted; `cls` leaves out a shift right after
input, as the browser marks it. The record holds nothing of a frame's, so
inside `in-frame` all three are refused.

`press <key>…` types its keys one after another, never as a chord; a
modifier rides one key as `Shift+c` or `Control+a`. A key is one
character (a letter, a digit, a sign such as `.`, `-` or `+`, or `å`), or `Enter`, `Tab`, `Escape`, `Space`, `Backspace`,
`Delete`, `Home`, `End`, `PageUp`, `PageDown` or `ArrowUp`, `ArrowDown`,
`ArrowLeft`, `ArrowRight`; `Shift` with a digit types the sign on it of a US
keyboard (`Shift+1` is `!`, `Shift+.` is `>`); on firefox and webkit a
chord with a modifier is `key-unsupported`. `on=<locator>`
focuses the target once, before the first key; an element that takes no
focus (a disabled field, a hidden one, a paragraph) ends the step
`action-no-effect`, as it does `focus`. `Enter` breaks a line in
a textarea and submits a form from its field, as a keyboard's does. A key
under `Control`, `Alt` or `Meta` types nothing: the page hears the
shortcut, and the full class also performs the editing ones it knows
(`Control+a`), which light does not. A multi-key `press`
reports one record per key, addressed `…/key[i]` under the step and
observing `pressed <key> (i/n)`, so a failure names the exact
keystroke: the keys before it stay `ok` and the keys after it record
`not-run`. A single-key `press` keeps its one record. Nothing can be
checked between the keys of one `press`; to check the page after each
key, write one `press` per key with the check between them.

### Saved captures and the `html` read

`save=#true|#false` on `text`, `attr`, `value`, `title`, `url`, `html`,
`list` and `eval` decides whether the capture's value is written to the
run tree as `captures/NNNN-<name>.<ext>` (`NNNN` counts the run's saved
captures from 0001) or stays inline in the records. Absent, it follows
the header's `capture-storage`: `inline` keeps the value, `artifacts`
saves it once it reaches `min-bytes`. The variable always binds the
full value, whatever is saved. The value is redacted first, encoded,
verified against the run's secrets, then written (mode 0600): `text`
as UTF-8, `html` as markup, `list` and `html all=#true` as NDJSON (one
`list` row, or one `{"index":N,"html":"…"}` object, per line), `eval`
as compact JSON. The step records its sha256 and byte length, and its
`observed` holds only the first 512 bytes (`observed_truncated`). A
saved capture needs `as=` (`save=#true` without it is refused
`capture-save-without-as`) and is never secret (`save=#true` on a
`secret=#true` capture is refused `capture-save-secret`). An inline
capture over 1 MiB, or inline captures over 8 MiB together, fail the
step `capture-too-large-inline` (exit 3), and `optional=#true` does not
absorb it: save such a value instead. Every saved capture is listed in
the summary's `captures` array and in `captures.ndjson` (see
`output_and_verbosity.md`).

`html` has these forms, each saveable the same way:

| Form                          | Reads                                                                                                           |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `html as=x` or `html "document"` | the rendered document: the doctype and the document element's outerHTML, the top document only (`in-frame` scopes it) |
| `html "<locator>"`            | the one matching element's innerHTML, on both classes (`inner=#true` spells the default) |
| `html "<locator>" outer=#true` | the element's outerHTML, its own tag included |
| `html "<locator>" all=#true [min=N]` | every match, in document order, each innerHTML (outerHTML with `outer=#true`): a list inline, NDJSON when saved; zero matches is a value, and `min=N` refuses fewer `capture-below-min` |
| `html source=#true`           | the main document as the network delivered it (no target), its charset recorded and its file extension following its `Content-Type`; on light only for a document the engine decoded as UTF-8, any other failing `source-unavailable` |
| `html "<locator>" shadow=#true` | the element's markup with open shadow roots serialised, the same on both classes; closed roots are not serialised and the run declares the limitation `closed-shadow-roots-unreached` |

An element `html` read is its innerHTML on both classes, as
`scraping_patterns.md` says; `outer=#true` is the opt-in for the
element's own tag. (The light class used to return outerHTML for it, a
divergence now fixed.) Only the no-target form is outerHTML of the
document element, after the doctype. Options that exclude one another
are refused `html-form`: `source=` takes no target, `inner=`, `outer=`,
`all=`, `shadow=` or `min=`; `inner=` and `outer=` exclude each other
and each needs a target; `all=` needs a target; `min=` needs `all=`.
`source=#true` and
`shadow=#true` run on both classes and under an engine without the
capability are refused `engine-lacks-capability`;
`all=#true` and `source=#true` take no `optional=#true`
(`optional-not-applicable`). An `html` read with `as=` that is not
optional is a required capture under `purpose extract`.

Common properties: `as=<var>` captures a result, `label="…"` names the
reporting line (its `${…}` references take their values when the step
runs, so a check in a loop names its item, and one that does not
resolve stays as written), `timeout-ms=` bounds one step, `secret=#true` marks a
capture secret, `save=#true|#false` writes or keeps inline a saveable
capture, `show=` chooses how a capture prints in text output
(`none`, `value`, `json`, `table`, `path`), and `optional=#true`
marks a step whose failure is a declared elision instead of an error.

### Optional steps

An `optional` step that fails with a step-level error records a
counted `warn` carrying that error's code, binds nothing, and the walk
continues with the next step, which reads the page as it actually is.
This holds for every verb that takes `optional`:

- reads, actions, frame entry, capture verbs and a scoped `axe`: a
  locator that matches nothing or more than one element
  (`locator-zero`, `locator-ambiguous`), or a read whose element lacks
  the attribute or value it asks for;
- navigation: a `goto`, `reload`, `back` or `forward` that fails
  (`navigation-failed`, or `host-refused` where `allow-hosts` refused
  it, whose guard check still fails);
- waits: a condition that does not hold within its bound
  (`step-timeout`);
- `http`: an answer outside 2xx without `capture=#true`
  (`http-failed`); a connection, DNS, TLS or timeout failure still
  errors;
- `response`: nothing matched within its bound
  (`response-unmatched`);
- `download`: the download did not complete (`step-timeout`,
  `download-failed`);
- `pixels`: a shot that cannot be read, or a point outside it;
- a named `cookies` read that matched other than one cookie
  (`cookie-unmatched`);
- any step marked `secret=#true` whose bound value is shorter than 4
  bytes (`secret-too-short`; see Variables below).

Some failures are never absorbed. An infrastructure-class failure
(exit 4) ends the run whatever the step says. An unset `${…}`
reference is never absorbed. An `eval` that throws, answers a promise
that rejects, or answers no JSON still errors: on `eval`, `optional` absorbs only a short secret.
Where a verb has no miss of its own — `url`, `title`, `count`, `list`,
`console`, `provider` — vet refuses `optional=#true`
(`optional-not-applicable`); on `let`, `set`, `storage` and an unnamed
`cookies` read it is accepted only beside `secret=#true`, because a
short secret is their only miss.

Because the walk continues, a later step that depends on what the
optional step would have done meets the page as it is and fails on its
own terms. Use `optional` for what is genuinely sometimes absent, and
`forbid optional` for suites that must contain none.

A selector the page's CSS parser refuses (`css=li:(`) is a mistake of the
document, not a miss: the step ends as `operand-invalid` (exit 3), under
`optional` too.

A read a navigation interrupts is asked again of the page that comes; an
action never is, since it may have acted. What a script of the page throws
as it is read (a getter, say) ends the step as `eval-failed` (exit 3).

## Checks and comparisons

One comparison form serves `expect`, `if`, `until` and `retry-until`:
`<actual> <op> <expected>`, with the scalar operators `eq`, `ne`, `lt`,
`le`, `gt`, `ge`, `approx` (with `tol=`), `contains`, `not-contains`,
`starts-with`, `ends-with`, `matches` and `not-matches`, and the two
list modes `count-eq` and `contains-any`. `eq` and `ne` compare two
numbers as numbers (`1.0` is `1`, `007` is `7`), whole ones digit by
digit whatever their length (a number in a JSON read past 64 bits is
rounded before that: carry such an id as a string), and any other pair as text; `matches
"^007$"` tells the spelling. `lt`, `le`, `gt`, `ge` and `approx` take
numbers alone: over text they are the step error `operand-invalid` (exit
3), and so is a value of the wrong shape under `expect-fields`,
`expect-ordered` or `expect-same-set`, an `each` over what
is no list, or a `hit-test` point or `viewport` that is no number. (Until the code existed these were reported as `unset-variable`;
the exit code is unchanged.) A list-typed actual — a
captured or file-sourced list — compares only under the list modes:
`count-eq` holds when the list's length equals its expected operand,
one nonnegative integer, and `contains-any` holds when at least one
list item equals at least one expected item (the candidate may be a
scalar or a list; equality follows `eq`'s scalar semantics). A record
equals no value, so a list of them (`list` with fields) is refused there
too: judge one field in an `each`, or read the values alone with `html …
all=#true`. Anything
else over a list-typed operand is refused, and `in` everywhere (write
`matches "^(a|b)$"`) — at `vet`
when the document shows it statically, otherwise at run time — by the
code `list-compare-mode`. The same holds for a record: a scalar operator
over a bare record reference is refused, so compare one of its fields
(`${shift.cls}`) or check the whole record under `expect-fields`. Vet
sees the type of a reference to a read that always binds a list —
`list`, `storage`, `console`, `stability`, `axe`, `lighthouse`,
`cookies` without a name, and `html`, `style` and `box` with
`all=#true` — or always binds one record — `cls`, `box`, `style`,
`overflow-x`, `hit-test`, `natural`, `http` and `response` — and its
refusal names the fields or the list's `${name.count}` (`overflow-x`
binds `scroll-width`, `client-width`, `scroll-height` and
`client-height`); a list mode whose actual is not a list and a
`count-eq` whose expected is not a nonnegative integer are refused as
`list-operand-required` and `count-expected-invalid`. Every document
needs at least one check, or a declared `purpose extract` with a required
capture; reads alone never make a run pass (see `exit_codes.md`).
A `list` reads what its `field` children name, `list "css=li" as=rows {
field "label" text; }`, and each item is a record of them
(`${rows[0].label}`). Without one it only counts the matches: its items
hold nothing, so use it with `count-eq` or `${rows.count}`; a check that
compares the items (`contains-any`, `expect-same-set`, `expect-ordered`)
refuses it.
A field reads the item itself, or with `of="css=.price"` the first match
inside it (`css=` or `testid=`); `field "to" attr "href"` and `field "ink"
style "color"` name what they read (`field "color" style` reads the
property of the field's own name), and the other kinds take nothing more
(`field-argument`). Where the item has no such element, attribute or
value the field is the empty string, whatever `min=` says, so check a
field that must be there.
`list` and `count` take `min=<n>`: a result below `n` is the step error
`capture-below-min` (exit 3), and `min=0` is the same as unset. Put it on
the `list` or `count` of every extraction (an empty list is otherwise a
quiet value), and note that a capture inside a loop counts once per
iteration in `captures_executed`.

`expect-no-request "<pattern>" [method=<M>] [type=<T>]
[within-ms=<ms>] { <steps> }` asserts that something did not happen:
it watches the requests the page sends while its steps run and for
`within-ms` after them (1000 by default), and it is one counted check
that holds where no request whose URL matches the glob (and whose
method and type match, when written) was sent. A match fails it, and
its record observes the request (`POST https://…/api/contact`). `type`
is the request's kind as the browser reports it: `document`, `xhr`,
`fetch`, `script`, `stylesheet`, `image` or `font`; `type=document`
around a link's click is a check that the click loaded no document
(client-side navigation). Its steps are those of a `response` block.
It needs network events, so it runs where `response` does. It hears the
page's own requests, those of its frames (of another site too) and of
its workers, its WebSockets, and the address a tab it opens goes to,
with each it is sent on to (`type=document`; not what that tab asks for
next). In an attached browser, whose tabs are left alone, only the
address the tab comes to stand at is heard, never one that was sent on,
had no content or was a file (the record says how many tabs came to none).
A link that downloads is heard by the address its file came from, not by
those it was sent on from. On chromium it also hears a shared or a service
worker of the page's context, the script of a new service worker, a
WebTransport, and what a page or a frame asks for as it is left (a beacon on
`pagehide`). Not heard, or not surely: what a frame of another site asks for
as it goes (the record says how many went), a service worker's script that is asked for again
and has not changed, a WebSocket opened at the moment
its page is left, `<link rel=prerender>`, and, in an attached browser, a shared or a
service worker. The light engine tells of no WebSocket, loads no frame, asks for no
image or font and sends no beacon (the record says so where
one may be meant): check those on full or at the server.

`navigation "<pattern>" as=<name> [timeout-ms=<ms>] { <steps> }` binds
the URL of the first main-document request its steps make that matches
the glob, within the step's bound; a click that navigates nowhere
matching is `step-timeout` (exit 3). It sees what no `response` can: a
link the browser hands to another application. A `mailto:` or `tel:` link
loads no page and returns no response, but the browser still reports the
request, so

```kdl
navigation "mailto:**" as=mail {
    click "role=link[name=\"Write to us\"]"
}
expect "${mail}" starts-with "mailto:hello@"
```

checks where the contact link points, and the page stays where it was.
The pattern is the glob of `expect-no-request`, where `*` stops at `/`
and `**` does not, so a `mailto:` pattern whose address or query holds a
`/` needs `**`. An ordinary link's document request is captured the same
way (`navigation "**/pricing" as=to`). External protocols are captured on
the full class only: the light engine reports no request for them, so the
capture times out. On the full class, headless chromium holds a tab's
input for good once a page of it asks for such an application (`tel:`,
`sms:`, an app's own scheme; not `mailto:`): the next `click`, `tap`,
`hover`, `press`, `check` or `uncheck` in that tab ends as
`action-no-effect`, and a `goto` does not mend it. Capture it last, or go
on in a new `page`.
Its steps are those of a `response` block, and it needs network events.

A paginated list accumulates with `list "<locator>" append-to=<name>
append-limit=<n> [append-overflow=fail|elide] { field ... }` inside a
`repeat` or `each` body: each execution adds its rows to the list
`<name>`, which is visible after the loop and reads like any list
(`${name.count}`, `count-eq`, the list checks). `append-limit` is
required, from 1 to 10,000, and bounds the whole accumulation. Past
it, `fail` (the default) is the step error `append-overflow` (exit 3);
`elide` keeps the first `n` rows and declares the rest as the
limitation `append truncated: N rows past limit`. The reads that append
to one name must carry the same `field` rows (`append-shape`), the same
`append-limit`, `append-overflow`, `secret=` and `save=`
(`append-bound-mismatch`: one accumulation is one capture, secret or
not, saved or not), and stand in the same outermost loop
(`append-owner-split`), and the name must not be bound elsewhere
(`rebinding`). The accumulation belongs to the outermost `repeat` or
`each` that contains its reads: in nested loops it carries across the
outer iterations, and it is recorded once, when that outermost loop
ends. A `list` in a `retry-until`, a poll of one state and no
iteration, is refused `append-outside-loop`. A fragment is a scope of
its own: its `append-to` name is its own list, read as `${got.NAME}`
beyond an `include ... as=got`. `append-to` is refused outside a loop and in a
`retry-until`, whose body repeats a wait, not a page. `min=` applies to
each execution's own rows, not to the total: check the total with
`expect "${name}" count-eq` or a count comparison after the loop. The
accumulation is an extract capture, so a document whose only capture
is an append list passes `extract-no-capture`. The `next-page`
fragment of the extraction profile steps such a loop.

To compare one list with another, use the list checks rather than
`expect`: `expect-same-set "${a}" "${b}"` holds when both lists carry
the same items in any order, counting repeats, and `expect-ordered
"${rows}" asc|desc [key=<field>] [strict=#true]` holds when the list is
sorted: as numbers when every item is one, else all by the code points of
their text (so `Banana` comes before `apple`, `Åke` after `Zeb` and `10`
before `9`, whatever a language makes of them), by one record field when `key=` names it (`strict=#true` also
refuses two equal neighbours). An empty list fails, as it does under
`expect-fields`: there is nothing to judge. Neither is a list
mode of `expect`, and there is no list `ne` or list `contains`: write
the negative as its own check, for example `expect "${extra.count}"
eq 0` over a list read of the items that must not be there.

`expect "<text>" matches "<pattern>"` is the existential over a regular
expression: it holds when the pattern matches somewhere in the text.
The pattern is unanchored, the `regex` crate's dialect: `^` and `$`
anchor it to the whole text, and `not-matches` is its negation. A literal
pattern that does not compile is `pattern-invalid` at vet, as for
`expect-all-matches`; one that interpolates is judged when the step runs, where a pattern
that does not compile is the step error `pattern-invalid` (exit 3), the
same as for `expect-all-matches`, where a pattern that names a capture
group it lacks is `pattern-invalid` too. (Until the code existed, both
were reported as `unset-variable`, a code that says a variable was left
unset; the exit code is unchanged.)
`expect-all-matches "<text>" "<pattern>" <op> <expected> [group=<n>]
[allow-empty=#true] [label=…]` is its universal: it holds when every
match of the pattern in the text satisfies the comparison, `op` being
any scalar operator of `expect` and `tol=` going with `approx`. It
judges the whole match, or the capture group `group=` names (`group=1`
the first parenthesised group), as a scalar. One check is recorded, and
a failure's observed value is the first match that failed with its
place, `https://other.test/about (match 2 of 3)`. Every `<loc>` of a
sitemap starting with the site is one line:

```kdl
http GET "${origin}/sitemap.xml" as=sm
expect-all-matches "${sm.body}" "<loc>([^<]*)</loc>" starts-with "https://example.test/" group=1
```

With no match at all the check fails (`no match of the pattern in the
text`) instead of holding vacuously: a pattern that stopped matching, or
a page that lost its list, must not read as a pass. `allow-empty=#true`
accepts that case, for text that may legitimately hold no match, and a
match that fails still fails. A match whose group took no part in it
(`(a)|(b)` with `group=1` on the `b`) has no value to compare, so it
fails. The pattern is the `regex` crate's dialect, the same as
`matches`, and unanchored. A literal pattern that does not compile, or
a `group=` it has no group for, is `pattern-invalid` at vet; a pattern
that interpolates is judged when the step runs. The list modes
(`count-eq`, `contains-any`) and `in` are refused (`list-compare-mode`)
since each match is a scalar, and `tol=` beside any other operator than
`approx` is `tol-without-approx`. `text` and `pattern` are scalars: a
list-typed reference is an error.

A check compares values and reads nothing itself: `expect "css=#total"
eq "3"` would compare the locator's own text, so a literal locator as
the first operand is refused (`operand-locator`). Read first (`text
"css=#total" as=total`), then compare `"${total}"`.

A check that fails records what it saw and what it wanted, `observed` and
`expected`; one past 1024 bytes shows its first 512 and its length. An
operand read through a secret name (a `let`, a loop item, an `include`
input or export bound from one counts) shows as `«secret:<name>»`, or as
`(part of a secret)` where only some of it is.

A field read by its path (`${login.pin}`) is redacted from there on
wherever it appears, as the secret is. A list or record read out of a
secret, a loop item and a copy under another name are withheld where a
check, a `let` or a `set` would show them, and not elsewhere: do not put
one in a label or an address, or bind it with `secret=#true` first.

## Locators

| Form                                   | Matches                                                    |
| -------------------------------------- | ---------------------------------------------------------- |
| `css=<selector>`                       | a CSS selector                                             |
| `testid=<id>`                          | `[data-testid="<id>"]`                                     |
| `role=<role>`, `role=<role>[name="…"]` | an accessibility role, optionally with its accessible name |
| `label="…"`                            | a form control of any kind by its accessible label         |
| `text="…"`                             | an element by its whitespace-normalised text               |
| `focused`, `focused within <locator>`  | the active element                                         |

Names and text match exactly by default; `~=` matches a
case-insensitive substring (`text~="…"`, `[name~="…"]`) and `/…/` a
regular expression. A trailing `~<n>` picks the n-th match (1-based).
A single-element step whose locator matches nothing, or more than one
element without `~<n>`, is an execution error — never a silent first
match. `count` and `list` accept any number of matches, including zero;
with `~<n>` they read that one, so `count "css=h1~3"` is 1 or 0.

`~<n>` always binds to the whole locator: it counts the full match
list in document order, never one part of a compound selector.
`css=.card a~3` is the third `a` inside any `.card` on the page, not
the third `a` of each card (in a list field's `of=` it counts within the
item); to scope to one card, say so in the
selector (`css=.card:nth-of-type(2) a`). Because the count moves when
the page adds or removes matches, prefer a locator that matches once
by construction.

A `text=` locator matches every element whose own whitespace-normalised
text matches, so an element and the ancestors that hold nothing else
all match the same text — a link inside a list item matches with the
item. That is an ambiguity error, by design, never a silent pick. For
controls, use the role and its accessible name, which name one element:
`role=button[name="Save"]` rather than `text="Save"`, and
`role=link[name="Help"]` rather than `text="Help"`; keep `text=` for
static content, with `~<n>` or a narrower locator where ancestors share
the text. `text~=` matches every ancestor up to `body`, since each holds
the text too: read a narrower element and compare it with `contains`
instead. What the `head` holds, as the title, never matches.
Role and label locators resolve over the accessibility tree on both
classes. Two semantics hold on both: a live region (`role=status`,
`role=alert`) has an empty accessible name, so a name predicate on it
matches nothing — read its content through the unnamed role or a
`text=` locator — and a role token is matched as spelled, so only real
ARIA roles resolve the same way on both classes (an unknown token is
emitted verbatim by the light engine and remapped to `generic` by the
full one). Porting Playwright-style lookups, whose name matching
defaults to substring, is covered in the testing profile's
`migrating_from_playwright.md`.

`css=`, `testid=` and `text=` do not look inside a shadow root; `role=`
and `label=` do. Inside `in-frame` only `css=`, `testid=` and `text=`
resolve, and in a list field's `of=` only `css=` and `testid=`; vet refuses
the others there (`locator-scope`). A frame itself is `css=iframe`:
`role=iframe` finds none on the full class. `in-frame` waits, within the
step's bound, for the frame's own document: scrolling to a lazy one, and
ending `step-timeout` where none comes. The block stays in the frame
it entered when another comes to match the locator, and once that frame
is gone its steps end as `locator-zero`, unless the page put one other in
its place. The two classes compute an accessible name each in its own way:
where hidden parts, pictures or line breaks make up a name, `~=` or
`testid=` holds on both. On full a name is as shown, so a button whose
style writes it in capitals is `SAVE` there and `Save` on light: `~=`
finds both. Which elements have a role differs at the edges
too: a button marked `role="presentation"` counts as one on full alone, a
control under `content-visibility: hidden` on light alone.
Steps that name an element read the frame's; so do `expect-focused`,
`overflow-x`, `html`, `wait-animations-settled` and `wait-fonts` without
one. A `screenshot target=` and a `mask` find the element where the frame
shows it. `title`, `url`, `eval`, `hit-test`, `console` and a `screenshot`
of no target are the page's there too.

A frame that is turned, mirrored or skewed, by itself or by what holds it, is
followed: a click lands where the element is drawn, and a picture of an
element shows the upright box around it. In one that perspective bends by more than a
few pixels, or
that an `offset-path` turns along itself, a step that needs a place on the
screen ends `action-no-effect`. So does a click or tap in a frame no person can use there
(`visibility: hidden`, `pointer-events: none`, `inert`, or clipped away at that
point or under something drawn around it), once the pointer has come to its
place and the page has not opened it at that; the step names which. Where the page takes the frame away as the pointer
comes, a click says that none was seen on the element, or, in a frame of
another origin, ends `locator-zero` or says that nobody can tell.

A frame whose document is of another origin (a payment form, say) is entered
on chromium as one of the page's own is, and so are the frames within it.
Every guard holds there: `allow-hosts`, `external=block`, routes,
`expect-no-request`, the console and error guards, popups and redaction. A
frame of another origin differs in this:

- The block works in the document it entered and in no other. Once the frame
  goes to another page, even of its own accord, or is removed, the next step
  ends `locator-zero` and does nothing: a new `in-frame` enters what is there.
- `press` without `on=` sends no key unless the frame has the focus
  (`action-no-effect`), so that none reaches the page around it.
- A click whose point something in a page around the frame lies over is not
  made, as on the page. `click`, `tap`, `check`, `wheel` and `mouse-path` first send
  the pointer there, until the frame has it: where the page around it does
  instead, the step ends `action-no-effect`.
- The browser draws such a frame only while a part of it is in the window,
  and of one much larger than the window (from some 1.3 times it) not all. A
  `screenshot target=` in it scrolls the page there for the shot and back, and
  an element larger than the window ends `screenshot-failed`. A picture of the
  page around it (`scope=full`, a `target` or a `rect`) scrolls nothing: a
  frame outside the window is blank in it, and the step's record names it
  (`blank in it, …`), and one drawn in part as `(a part)`. So it does a
  `loading=lazy` frame of any origin that has not loaded yet. Scroll to the
  frame first, or take a larger `viewport`.
  One in a closed shadow root, in an `<object>` or `<embed>`, or inside another
  frame of another origin, is blank there unnamed.
- A frame that shows the browser's own error page is not entered.

firefox and webkit enter no frame of another origin (`locator-zero`, which
names the engine): webprobe's scripts run there among the page's own, which
could answer for them.

## Variables

Captures, params, loop variables and matrix axes share one namespace
and are referenced as `${name}` or `${name.field}`. The probe, a
context, a loop body, a matrix cell and a fragment each open a scope;
`page` and `if` do not. A loop that ends on an `until` — `retry-until`,
and `repeat` with an `until` child — has a result: the poll or pass
whose `until` held. What that poll or pass bound is bound after the
loop, in the enclosing scope, so the value that satisfied the
condition is the one the next check reads, with no second read:

```kdl
retry-until max=40 every-ms=250 {
    text "css=article h1~1" as=h2
    until "${h2}" eq "Thinking in React"
}
expect "${h2}" eq "Thinking in React"
```

`repeat 3 index=i { … }` binds the round, from 0; `each … index=i` does the
same. The index stays the loop's own, and a `secret=#true` capture
stays secret after the loop. The names are bound once, as any other:
a later step or a second loop that binds the same name is refused as
`rebinding`, and a loop may not bind a name the enclosing scope already
holds. A loop whose bound exhausts is a step error, so nothing after it
reads its names. Every other loop — `each`, `matrix`, and `repeat`
without `until` — keeps its body's names inside it. Using a name that was never bound, or whose
optional read missed, is an error, never an empty value. `${…}`
interpolates inside `eval` script text too, before the script is
delivered; `init-script` text stays opaque, and a `${` anywhere in an
init-script body is refused.

`set <name> <value>` binds like `let` and may stand only at the
probe's top level, in a `context` or in a `page`; it binds at the
probe's own scope. In a one-shot run that is the only difference. In a
`webprobe session` a `set` name is the one binding that outlives its
segment, and a later `set` may replace it (see `js_packages.md`).

`let` and `set` take `default=<literal>`, bound in place of the value
when a reference in it names an entry the data lacks, so a JSON field
that may be absent has a value: `let flag "${d.json.flag}" default=#false`.
The default replaces the whole value when any one reference in it —
`"https://${d.json.host}/x"` included — names a key an object does not
hold or an index past the end of a list. It does not absorb anything
else: a name nothing bound, a path through a scalar (`${d.json.name.x}`
where `name` is a string) and a malformed path stay `unset-variable`,
since they are mistakes in the document and not a missing datum. An
explicit `null` is a value the data holds, so it is bound as null and
the default is not used; tell the two apart with `eq #null`. The
default is a literal (a string may interpolate; it is read only when
used) and is refused beside `secret=#true` (`secret-literal`) and on a
value that names no `${name.path}` or `${name[index]}` entry
(`optional-not-applicable`: nothing there can be absent). Vet does not
treat the name as known to host paths because of its default.

A reference may end in the `url` filter, `${name|url}`, which
percent-encodes the rendered value as one URL component (every byte
outside `A–Z a–z 0–9 - . _ ~`), so a query value carrying `+`, `&`, a
space or a slash arrives intact: `goto "/search?q=${term|url}"`.

The `path` filter, `${name|path}`, encodes the same way for one path
segment and also refuses a value that is empty, `.` or `..`:
percent-encoding leaves dots alone and a browser resolves `%2e%2e` as
`..`, so such a value would move the address out of its directory.
With it a slot cannot add a segment, climb out of one, or name a user
or host: `goto "https://en.wikipedia.org/wiki/${title|path}"` stays
under `/wiki/` whatever `title` holds (`../a@b` becomes
`..%2Fa%40b`). A refused value fails the step `unset-variable` (exit
3), and the value is not printed.

A filtered reference always renders text, never the bound value itself,
and any other filter name is refused at vet (`interpolation-malformed`).
An encoded secret stays redacted like its literal form, and so does one in
another letter case, with curved quotes, long dashes, other blanks or
characters no one sees, or spread over elements (one of under eight
characters over formatting ones such as `<span>` alone: any more would hide
numbers that merely stand beside each other). What an editable element holds
after a `fill` with a secret is redacted from then on too, whatever the
editor made of it. A page that spells a secret in a way of its own can still
show it: backwards, or with other text between its letters. What an error
names of a secret a page parsed or ran is redacted too, from six bytes
up: a shorter part of it can show.

A path segment is a field name written `.name` (lowercase words joined
by hyphens, `[a-z][a-z0-9]*(-[a-z0-9]+)*`), an index `[n]`, or a quoted
key `["any key"]`. The quoted form reads a field the plain spelling
cannot name — `${m.json["theme_color"]}`, `${site["Odd Key"]}`,
`${m.json["a.b"]}` — and reads the same entry `.name` would, on an
answer's `json`, a `read-file` or `const-from` json value and a record.
A key is one or more characters but `"`, `\`, `{`, `}`, `|` and control
characters, since the reference's own scanning reads those; an empty,
unclosed or such a key is `interpolation-malformed` at vet. A key that
is no such field is the `unset-variable` step error, naming it. The
plain spelling stays closed to underscores and capitals on purpose: it
is the one grammar of variable names (`VarName`), of `${name.path}`
locators and of `--set` params, where `_` and `-` would be two spellings
of one name; a JSON field is another system's name, so it is quoted,
whatever its characters. `["…"]` takes no `${…}` inside; a field named by
a bound value is still `.${name}`.

`each "${list}" as=item limit=N` iterates a captured list, or data a
read holds under a path: a JSON array of objects iterates as records
whose fields address (`each "${m.json.icons}" as=icon` reads
`${icon.src}`), and a JSON object iterates as its entries in key order,
each a record of `key` and `value` (a nested value is its JSON text).

A `matrix` is a cross product of axes (`axis width 320 768 1280`), each
binding its name in every cell. A cell is named by its values, after the
matrix's label if it has one: `{width=320}`, `widths/{width=320}`; a value that is empty or holds a space, a quote or
one of `,={}` is quoted there (`{q="?a=b"}`), and the same values
again, in another matrix or the next round of a loop, count on
(`{width=320}#2`), in the step paths too. The cells are fanned out and counted
before the lease, so an axis writes literal values; a `${…}` among them
is refused (`axis-not-literal`). An axis may instead take its values
from a host read vet performs: `axis id from="${routes.ids}"`, where
`routes` was bound earlier by a `read-file` (`format=json` or
`format=lines`), a `const-from` with `json-path=` or a `glob`, and the
reference is the whole value of `from=`. Vet reads the file under the
root, as any host read, takes the values from a JSON array of strings,
numbers or booleans (or the lines or paths a read holds), fans the
cells out and counts them against the loop ceiling below. An axis has
either `from=` or literal values. The run takes the same values from
the same read, never a second one, so a file that changes after vet
cannot change the cells. A file that is missing, outside the root or
not a non-empty list is refused as any host read is
(`host-file-missing`, `path-escapes-root`, `host-read-unmatched`), and
a name only the run binds (a page read, a `fetch`, a loop variable, an
`include` input) is refused as `axis-not-literal`, naming it.

### `const-from json-path=`

`const-from "<file>" json-path="<path>" as=<name>` binds what the path
selects in one JSON file; vet reads it before the lease. The grammar is
this subset of JSONPath and no more:

```text
path    = "$" step*
step    = "." name | "[" quoted "]" | "[" digits "]" | filter
quoted  = '"' key '"'                 key: any characters but '"'
filter  = "[?(" "@" member [ op literal ] ")]"
member  = "." name | "[" quoted "]"
op      = "==" | "!="                 spaces around it are allowed
literal = a JSON string, number, true, false or null
```

A `.name` or quoted step takes one entry of an object, a `[n]` step the
nth element of an array, and a filter keeps, in order, the elements of
an array for which its test holds, so it selects an array: `$.items[?(@.type=="contact")]`
is the list of the contact items, which `each` iterates and
`${contacts.count}`, `${contacts[0].url}` read. A step after a filter
applies to that array (`[0]` takes its first match); there is no
projection over the matches, no wildcard, no recursive descent, no
`&&` or `||` and no function. `@.name` is the field of the element
under test: an element that is not an object, or lacks the field, has
no value to compare, so it fails `==` and `[?(@.name)]` and passes
`!=`; `[?(@.name)]` holds when the field is there, even as `null`.
Numbers compare by value (`2` equals `2.0`). A filter that keeps nothing
selects an empty list, a value; a step that names a field or index
the value lacks, a filter over a value that is not an array, and any
text outside the grammar are `host-read-unmatched` at vet, naming the
step.

The path may carry `${…}` references, rendered as the file's path is,
from what is known before the lease (params, plain `let` values and
matrix axes): `$.n[${at}]`, `$.items[?(@.type=="${kind}")]`. The text
is spliced as written, so a value holding `"` breaks the literal it
stands in. A reference only the run knows is `host-path-unresolved`. A
matrix whose axis varies the path reads the file once per selection.

There are no unbounded loops: `each` needs `limit=` (a longer list fails
as a check does, exit 1, unless `overflow=elide`), and `repeat` takes
a count. Vet multiplies the bounds of nested loops along every nesting
path — each `each limit=`, `repeat` count, `retry-until max=` and
matrix cell count (a `from=` axis counted from the file vet read), through included fragments at every place they are
included — and refuses a document whose worst case exceeds 10,000
iterations (`loop-ceiling-exceeded`, naming the path and the product).
The ceiling is fixed; no header raises it. `run.json` records the
worst case as `loop_iterations`, and the accepted verdict of `vet`
states it. `if` takes one comparison; nest `if`
blocks to combine conditions. Reuse comes from fragments: `include <alias>.<fragment>`,
with `input` children supplying the fragment's values.

Secret values never appear as literals in a document. They enter
through a `secret` reference (below), `--set-env` (preferred, since a
`--set` value is visible to other local users in the process list),
`--set`, `env`, providers, or captures marked `secret=#true`.

A secret holds at least 4 bytes. A `--set` or `--set-env` of a secret `param` below
that is a usage error (exit 6), refused before any lease. A secret
bound at run time below it fails the step that binds it with
`secret-too-short` (exit 3) and binds nothing: a capture or provider
answer marked secret, a `let` or `set` with `secret=#true`, and an
`env` read marked `env "NAME" as=x secret=#true`. On a step marked
`optional=#true` the refusal is a declared elision instead: the step
records a warn carrying `secret-too-short`, the name stays unbound,
and the walk continues. On `let`, `set`, `storage` and `cookies`
without a name a short secret is the only miss there is, so vet
refuses `optional=#true` there unless `secret=#true` stands beside it
(`optional-not-applicable`). Every `env` read is
redacted whether marked or not; only a marked one is held to the
floor, so mark the reads whose values must stay secret.

## Secrets by reference

A session cookie, a token or an API key is never written into a
document. `secret "<reference>" as=<name>` names it: the head of the
reference says where it is read, and what follows is that source's own
key. The value is a secret of the run from the moment it is read —
bound as one before the step's own record is made — and is used like
any other `${name}`:

```kdl
probe "behind-a-session" {
    context site {
        secret "op://Music/Site/session" as=session
        clear-cookies "bot_detect_cleared"
        set-cookie "site_session" "${session}" url="https://site.example/"
        page {
            goto "https://site.example/account"
            title as=title
            expect "${title}" contains "Account"
        }
    }
}
```

| Reference                            | Read from                                                                                                                                      |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `op://vault/item/[section/]field`   | the 1Password CLI. webprobe runs `op read <reference>`; the command line carries the reference and nothing else, the answer travels on stdout |
| `env:NAME`                           | the environment variable `NAME`                                                                                                                |
| `<source>:<key>`                     | the command source `<source>`, declared once in the provider manifest (`providers.md`): a repository's own vault tool                           |

A reference is written whole: it interpolates nothing, since which
source to ask is settled before the lease. A reference that names no
source is refused at vet (`secret-reference`, exit 2), and one naming a
command source no manifest declares likewise
(`secret-source-undeclared`). Whether `op` is installed is never
vet's to judge: a document reads the same on a host without it, and
the run finds out.

A `secret` step runs where it stands. Put it in the header or in the
context, before the first page, so the name is bound before anything
uses it. It takes no `optional`: a reference that is not answered with
one clean line fails the step, naming the reference and its source kind
and never a value. A reference is resolved once per run (in a session, once
per command): the source is started once, and every `secret` step that
names the reference binds that one value.

| What happened                                                     | Code                | Exit |
| ----------------------------------------------------------------- | ------------------- | ---- |
| the source exits with a status other than zero, whatever it printed; or exits zero having printed nothing (no signed-in `op` session, no such item or key, a failure of its own); or exits zero with a process it left still holding its output when the step ends it: the answer is not whole, whatever its last line looks like; or the variable is not set | `secret-unresolved` | 3 |
| the source exits zero with an answer that is not one clean line: more than one line, a control character, leading or trailing whitespace, longer than 64 KiB, or not UTF-8 — for a command source and for `env:NAME` alike | `secret-malformed` | 3 |
| `op` is on no `PATH` entry, or a source's program could not start | `secret-unreachable` | 4 |
| the source outlived its bound, itself or through a process it left that would not die | `secret-timeout`    | 4 |
| the answer holds fewer than 4 bytes                                | `secret-too-short` | 3 |

What counts as one secret: exactly one line, not empty, with no control
character and no leading or trailing whitespace. The one thing removed
before this judges is the line's own ending (a `\n` or `\r\n` at the
very end); nothing else is trimmed. A value from `env:NAME` is held to
the same rule. A value of exactly 65,536 bytes is a secret; one byte more is
not. No deterministic condition is retryable: only a source that outlived
its bound, or could not be started, is. What a failing or malformed source prints — on standard
output or standard error — is its error, never its answer: none of it is
bound, and none of it reaches a message, a record, a log or a stream.

An answer binds only when it is whole. A line is ended by its own ending
or by the end of the output, and the step's end is neither. So when the
step ends a process the source left that still held the output, what had
been printed by then may be the whole answer or only the front of it,
and nothing tells the two apart: between binding a value that may be cut
and refusing one that may be whole, webprobe refuses. The answer is not
whole, whatever its last line looks like, and the step is
`secret-unresolved`, its record saying the source exited before its
answer was whole. A source may answer through a child it leaves behind
only when that child closes the output once it has printed: a background
child must not inherit the output (redirect it), or the source must wait
for the child.

`timeout-ms=` bounds the whole resolution, the source's run and the
reading of its output afterwards; without it the command source's own
`timeout-ms` applies, then 30 s; `timeout-ms=0` is refused at vet
(`secret-timeout-zero`). The source runs in a process group of
its own: at the bound the whole group is told to end and, within 2 s,
killed, so it reports `secret-timeout` at most about 2 s past its bound.
The first phase is real: every child webprobe starts begins with the
default signal mask — the children the launch starts under the grant,
and the tools it starts before any grant exists (the NSS tools that
provision a client certificate, and the request to relmap for a browser
build, through the lease's one `launch_tool`) — whatever webprobe blocks
in its own threads and whatever was left blocked for webprobe itself, so
each takes the signal.
The step's end is its own. Whether the source answered or outlived its
bound, what it left behind is ended before the step returns — the rest
of its group, and a process it put in a session of its own: on Linux
webprobe takes every orphan below it, so such a process is found
wherever its session went. A holder of the output therefore holds
nothing: the step ends with the source's own answer, or the lack of one,
and never with an answer a holder was still open on (see above: such an
answer is not whole).
When something was ended, the step's record says how many processes;
when the platform gives the step no hold (anywhere but Linux), the run
declares `secret-leftover-unheld`; when a process would not die,
`secret-leftover-outlived`.
A source's standard error is
dropped unread: what `op` says about a vault or an account reaches no
record, log or stream. The child receives `PATH`, `HOME`, `LANG` and
nothing else of webprobe's environment, beside `OP_SERVICE_ACCOUNT_TOKEN`
for `op` when it is set and the `env-pass` list a command source
declares. A key that begins with `-` is refused at vet
(`secret-reference`), since a source's program would read it as one of
its own flags.

The value appears in nothing webprobe writes: not the step record
(which shows `«secret:<name>»`), the run tree, the logs or either
stream, and the leak scan reads the run tree back for it. Two things
stay outside that promise, by the document's own asking. A `print` or
a check that interpolates the name is redacted like any secret. A
cookie jar a document saves (`cookies save=`) is written under the
document root, outside the run tree, and holds every cookie as the
site sent it: do not save a jar that holds a referenced secret.
