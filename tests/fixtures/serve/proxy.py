#!/usr/bin/env python3
"""The fixture proxy: an HTTP proxy on a fixed loopback port that
answers 407 until a request carries the one credential it knows, then
serves a marked page for any absolute-form request. The port webprobe
injects serves the health path alone, so the serve wait can see it."""
import base64
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HEALTH_PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
PROXY_PORT = 38417
if HEALTH_PORT <= 0:
    sys.exit("WEBPROBE_SERVE_PORT is not set or not a port")

EXPECTED = "Basic " + base64.b64encode(b"fixture-proxy-user:fixture-proxy-pass-1").decode()
PAGE = b"<!doctype html><html><body><h1>via-proxy</h1></body></html>"


class Health(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.headers.get("Proxy-Authorization") != EXPECTED:
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="fixture"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *_args):
        pass


proxy = ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), Proxy)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", HEALTH_PORT), Health).serve_forever()
