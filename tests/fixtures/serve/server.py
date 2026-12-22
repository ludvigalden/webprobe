#!/usr/bin/env python3
"""The fixture serve command: a small HTTP server on the port webprobe
injects, bound on both loopbacks like the built-in static server,
healthy once it has bound, with a health path and a marked page."""
import errno
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
if PORT <= 0:
    sys.exit("WEBPROBE_SERVE_PORT is not set or not a port")

PAGE = (
    b"<!doctype html><html><body>"
    b'<h1 data-testid="serve-marker">command-served</h1>'
    b"</body></html>"
)

# A short delay before binding, so a health wait records a real
# first-healthy duration instead of an instant zero.
time.sleep(0.25)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/stream":
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                while True:
                    self.wfile.write(b": ping\n\n")
                    time.sleep(0.05)
            except OSError:
                return
        if self.path == "/healthz":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            body = PAGE
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # A server that logs its requests, at length.
        if self.path == "/logged":
            sys.stderr.write("request " + "x" * 9000 + "\n")

    def log_message(self, *_args):
        pass


class Server6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


servers = [ThreadingHTTPServer(("127.0.0.1", PORT), Handler)]
try:
    servers.append(Server6(("::1", PORT), Handler))
except OSError as error:
    # A host without an IPv6 loopback is served on IPv4 alone.
    if error.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
        raise
for server in servers[:-1]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
servers[-1].serve_forever()
