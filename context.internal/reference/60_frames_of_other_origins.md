# Frames of other origins

How `in-frame` enters a frame whose document is of another origin than the
page's, and what holds there. The step's documented behaviour is the
consumer module's (`document_anatomy.md`); this page records the design.

## What such a frame is

A frame of the page's own origin is a document one script reaches through
`contentDocument`, and `in-frame` keeps entering it so. Another origin's is
not, and the browser runs it in one of two ways:

- **a target of its own**, where it is of another site (or sandboxed): its
  own process and its own protocol session, which the driver already
  attaches, paused, before the frame's first request (`follow_kin`);
- **an execution context of its own** on the session of the document that
  holds it, where it is another origin of the same site.

Both are one thing to a step: a `Session` value of the frame (`Abroad`),
which names the protocol session that serves it and holds webprobe's
isolated world in the frame's document. Nested frames repeat this, each
from the one it stands in.

## One document, or none

The world is made once, as the block enters, in the document that stands
then, and is never made again. It carries a mark no page knows, checked by
every script, so a context number given again cannot stand in for it. A
frame that goes to another document, another origin or another process, or
is taken out of the page, takes the world with it: the next step in the
block fails `locator-zero` ("the frame … the block entered is gone") and a
new `in-frame` enters what stands there now. Nothing in the block is asked
again of a later document. (A same-origin frame follows its element from
document to document, as before: no origin changes under the step there.)

The frame's element is kept as an object of the holding document's world.
Its frame id, read from the browser and not from the page, picks the
session. An error page is refused; a blank document in front of one still
to come is waited for.

## Where each thing goes

| Thing | Where |
|---|---|
| Scripts of reads, waits and actions; DOM calls; `upload` | the frame's session, in its world |
| A custom element's own `value` | the page world of the frame's document, reached through the element |
| Mouse, touch, wheel | the page's session: the browser routes a point of the window by what lies there |
| Keys and inserted text | the frame's session, once the frame's document says it has the focus: text goes to no document outside the frame's process |
| Captures, `title`, `url`, `eval`, `hit-test`, `console`, `storage`, `cookies` | the page, as in any `in-frame` |

A point or box in a frame is mapped out one holding element at a time
(border, padding, scale), each in the document that holds it. There the
same questions are asked again: is the point in the window, does something
lie over it, is the frame shown at all. Scrolling into view does the same,
from the inside out.

## The guards

None is armed by entering: each holds in every frame from its first
request, entered or not, because the page is set up so.

- `allow-hosts`: the router judges what the frame's session pauses, and the
  context's proxy drops what no router sees.
- `route`, `expect-no-request`, `external=block`, `response`, the console
  and page-error guards, HAR: the page's `kin` sessions are heard and
  answered as the page's own.
- Dialogs are told on the page's session. A file's start is told on the
  frame's: `download` hears the page's `kin` sessions too, and listens for
  the click in the frame the block is in.
- A tab a frame opens names the page as its opener, so `popup` and the
  watch over strays hold.
- Secrets are redacted where the transport and the report write, whichever
  session an answer came by.
- A read's script runs in the isolated world, so nothing the frame's
  scripts replace decides an answer.

## Engines

| Engine | Frame of another origin |
|---|---|
| chromium (launched, served or attached) | entered |
| firefox, webkit | refused (`locator-zero`, naming the engine): webprobe's scripts run in the page's own realm there, and neither routes requests, so neither what is read nor where it is sent could be held to the same standard |
| lightpanda | `in-frame` is refused at vet: it loads no frame |

## What is left

Two origins of one site share a process, and the browser sends keys to
whichever of its frames has the focus. The focus is asked for right before
each key and what an editor holds is read back after, but a hostile
same-site frame that takes the focus in between gets that text. The same
holds of the page and any frame it embeds. `fill` of a plain field is not
affected: it sets the value in the document it read, and no key is sent.
