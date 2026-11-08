#!/usr/bin/env python3
"""The never-healthy fixture serve command: binds the injected port on
both loopbacks and answers its page, but the health path never turns
healthy."""
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
if PORT <= 0:
    sys.exit("WEBPROBE_SERVE_PORT is not set or not a port")

PAGE = b"<!doctype html><html><body>never healthy</body></html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = PAGE if self.path != "/healthz" else b'{"ok":false}'
        self.send_response(503 if self.path == "/healthz" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Server6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


servers = [
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler),
    Server6(("::1", PORT), Handler),
]
for server in servers[:-1]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
servers[-1].serve_forever()
