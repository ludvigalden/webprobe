#!/usr/bin/env python3
"""The expressions fixture server: fixed JSON and XML answers on the port
the harness injects, for the cases of this suite that read an answer's
fields or scan its text. Each request's method and path is appended to
`hits.log` beside this file."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))

SITE = {
    "theme_color": "#112233",
    "Odd Key": "spaced",
    "a.b": "dotted",
    "a-b": "hyphenated",
    "flag": None,
    "present": "here",
    "items": [
        {"type": "contact", "url": "/c1"},
        {"type": "page", "url": "/p1"},
        {"type": "contact", "url": "/c2"},
    ],
}

def sitemap(*locs):
    rows = "".join(f"<url><loc>{loc}</loc></url>" for loc in locs)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{rows}</urlset>"
    )

BODIES = {
    "/site.json": ("application/json", json.dumps(SITE)),
    "/sitemap.xml": ("application/xml", sitemap(
        "https://example.test/", "https://example.test/about", "https://example.test/work/a")),
    "/sitemap-stray.xml": ("application/xml", sitemap(
        "https://example.test/", "https://other.test/about", "https://example.test/work/a")),
    "/sitemap-empty.xml": ("application/xml", sitemap()),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        try:
            with open(os.path.join(HERE, "hits.log"), "a", encoding="utf-8") as log:
                log.write(f"GET {self.path}\n")
        except OSError:
            pass
        kind, body = BODIES.get(self.path, ("text/plain", None))
        if body is None:
            kind, body, status = "text/plain", "no route", 404
        else:
            status = 200
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    if PORT <= 0:
        raise SystemExit("WEBPROBE_SERVE_PORT is not set or is not a port")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
