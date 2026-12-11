#!/usr/bin/env python3
"""The fetch fixture server: deterministic answers on the port the
harness injects, for the `fetch` cases of this suite.

Every body is built here, byte for byte, and the committed `.golden`
files are the same expressions, so a fetched file that equals its
golden is the body as served. Each request's method and path is appended
to `hits.log` beside this file — never a header's value — so a case can
show the server was asked.
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SENTINEL = "fixture-fetch-sentinel-copper-beech"

# A PDF-shaped head, every byte value eight times over, CR-LF and bytes
# no UTF-8 decoder accepts.
HEAD = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
BYTES = HEAD + bytes(range(256)) * 8 + b"\r\n\r\n" + b"\x00\x80\xff\xfe" + b"%%EOF\r\n"
CRLF = b"first line\r\nsecond line\r\n\x80\x81\xff\xfe\r\nlast line\r\n"
SENTINEL_BODY = b"token=" + SENTINEL.encode() + b"\r\n"
BLOCK = bytes(range(255, -1, -1)) * 4096
LARGE = BLOCK * 3

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "hits.log")


def note(method, path):
    try:
        with open(LOG, "a", encoding="utf-8") as log:
            log.write(f"{method} {path}\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def whole(self, status, body, kind):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def chunked(self, pieces, kind):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for piece in pieces:
            self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
            self.wfile.flush()

    def cut(self):
        # End the connection from this side: no terminator, no close
        # framed by Content-Length's end.
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.close_connection = True

    def do_GET(self):
        path = self.path
        note(self.command, path)
        tail = path.rsplit("/", 1)[-1]
        if path.startswith("/status/") and tail.isdigit():
            return self.whole(int(tail), b"no such file", "text/plain")
        if path == "/bytes":
            return self.whole(200, BYTES, "application/pdf")
        if path == "/crlf":
            return self.whole(200, CRLF, "text/plain")
        if path == "/zero":
            return self.whole(200, b"", "application/pdf")
        if path == "/sentinel":
            token = self.headers.get("X-Token", "")
            body = b"token=" + token.encode() + b"\r\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Echo", token)
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/short":
            # Declares the whole body, sends half, closes.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(BYTES)))
            self.end_headers()
            self.wfile.write(BYTES[: len(BYTES) // 2])
            return self.cut()
        if path == "/drop":
            # Chunked, cut after the first chunk with no terminator.
            self.chunked([BLOCK], "application/pdf")
            return self.cut()
        if path == "/large":
            return self.whole(200, LARGE, "application/pdf")
        if path == "/large-stream":
            return self.chunked([BLOCK, BLOCK, BLOCK], "application/pdf")
        return self.whole(404, b"no route", "text/plain")

    def log_message(self, *_args):
        pass


def main():
    port = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
    if port <= 0:
        raise SystemExit("WEBPROBE_SERVE_PORT is not set or is not a port")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
