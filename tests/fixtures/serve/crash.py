#!/usr/bin/env python3
"""The crashing fixture serve command: a real server that binds the
injected port on both loopbacks, turns healthy and answers its page,
then exits on its own mid-run, so a run that already used it learns the
crash at its teardown. Run without a health wait, the same early exit
lands in the readiness gate instead."""
import errno
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
if PORT <= 0:
    sys.exit("WEBPROBE_SERVE_PORT is not set or not a port")

PAGE = (
    b"<!doctype html><html><body>"
    b'<h1 data-testid="serve-marker">command-served</h1>'
    b"</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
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

    def log_message(self, *_args):
        pass


# Healthy and serving for a moment, then gone on its own.
threading.Timer(1.2, os._exit, args=(1,)).start()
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
