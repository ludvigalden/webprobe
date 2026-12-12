#!/usr/bin/env python3
"""The fetch fixture server: deterministic answers on the port the
harness injects, for the `fetch` cases of this suite.

Every body is built here, byte for byte, and the committed `.golden`
files are the same expressions, so a fetched file that equals its
golden is the body as served. Each request's method and path is appended
to `hits.log` beside this file, with what the request carried as names
and yes/no facts — never a header's value — so a case can show the
server was asked, and how.

The server listens on two loopback addresses, `127.0.0.1` and
`127.0.0.2`, at the one port: a redirect from one to the other changes
host, which a fetch must treat differently from one that stays.
"""
import os
import socket
import struct
import threading
import time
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
BLOCK_BYTES = 64 * 1024

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "hits.log")
PORT = int(os.environ.get("WEBPROBE_SERVE_PORT", "0"))
OTHER = f"http://127.0.0.2:{PORT}"
SECOND_PORT = 0


def note(method, path, facts=""):
    try:
        with open(LOG, "a", encoding="utf-8") as log:
            log.write(f"{method} {path}{' ' + facts if facts else ''}\n")
    except OSError:
        pass


def facts_of(headers):
    """What a request carried, as a jar cookie's name and yes/no."""
    cookie = headers.get("Cookie", "")
    names = sorted(
        piece.split("=", 1)[0].strip()
        for piece in cookie.split(";")
        if "=" in piece
    )
    def yes(name):
        return "yes" if headers.get(name) else "no"
    return (
        f"cookie={','.join(names) or '-'} "
        f"authorization={yes('Authorization')} custom={yes('X-Custom')} "
        f"host={headers.get('Host', '-')}"
    )


def gone(connection):
    """Whether the peer has closed its end, without reading anything."""
    connection.settimeout(0.05)
    try:
        return connection.recv(1, socket.MSG_PEEK) == b""
    except socket.timeout:
        return False
    except OSError:
        return True
    finally:
        connection.settimeout(None)


def dribble(handler, body, pause):
    """Send `body` in blocks, pausing `pause` seconds after each; the
    count of blocks the peer stayed for is returned."""
    blocks = 0
    for at in range(0, len(body), BLOCK_BYTES):
        try:
            handler.wfile.write(body[at : at + BLOCK_BYTES])
            handler.wfile.flush()
        except OSError:
            break
        blocks += 1
        time.sleep(pause)
    return blocks


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def whole(self, status, body, kind):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def chunked(self, pieces, kind, extra=(), terminate=True):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for piece in pieces:
            self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
            self.wfile.flush()
        if terminate:
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

    def redirect(self, status, location):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        self.send_header("Location", location)
        self.end_headers()

    def cut(self):
        # End the connection from this side: no terminator, no close
        # framed by Content-Length's end.
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.close_connection = True

    def reset(self):
        # End the connection from this side with a reset: what was sent
        # and not yet read is dropped, and the peer's next read errors.
        try:
            self.wfile.flush()
            self.connection.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            self.connection.close()
        except OSError:
            pass
        self.close_connection = True

    def do_GET(self):
        path = self.path
        note(self.command, path, facts_of(self.headers))
        parts = path.split("/")
        tail = parts[-1]
        code = parts[-2] if len(parts) >= 3 else ""
        if path.startswith("/status/") and tail.isdigit():
            if tail == "204":
                # No content: a 204 carries neither a length nor a body.
                self.send_response(204)
                self.end_headers()
                return
            if tail == "206":
                return self.whole(206, BYTES[:49], "application/pdf")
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
        if path == "/echo":
            # The request's own facts, as `facts_of` spells them: names
            # and yes/no, never a value.
            return self.whole(200, (facts_of(self.headers) + "\n").encode(), "text/plain")
        if code.isdigit() and len(parts) == 4 and parts[1] in ("redir", "other", "rel", "port", "sub"):
            if parts[1] == "redir":
                return self.redirect(int(code), f"/{tail}")
            if parts[1] == "other":
                return self.redirect(int(code), f"{OTHER}/{tail}")
            if parts[1] == "port":
                # The same host on another port: another origin.
                return self.redirect(int(code), f"http://127.0.0.1:{SECOND_PORT}/{tail}")
            if parts[1] == "sub":
                # A subdomain of the named host, on its port.
                host = self.headers.get("Host", "")
                port = host.rsplit(":", 1)[-1] if ":" in host else "80"
                return self.redirect(int(code), f"http://files.{host.rsplit(':', 1)[0]}:{port}/{tail}")
            # A relative reference: resolved against the answering URL's
            # directory, as a browser would.
            return self.redirect(int(code), f"../../{tail}")
        if path == "/loop":
            return self.redirect(302, "/loop")
        if path == "/short":
            # Declares the whole body, sends half, closes.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(BYTES)))
            self.end_headers()
            self.wfile.write(BYTES[: len(BYTES) // 2])
            self.wfile.flush()
            self.cut()
            return
        if path == "/drop":
            # Chunked, cut after the first chunk with no terminator.
            self.chunked([BLOCK], "application/pdf", terminate=False)
            self.cut()
            return
        if path == "/large":
            # Declares 3 MiB and sends it in blocks, after a pause that
            # lets a client refusing the declared length be gone first.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(LARGE)))
            self.end_headers()
            self.wfile.flush()
            deadline = time.time() + 2.0
            while time.time() < deadline and not gone(self.connection):
                time.sleep(0.05)
            blocks = 0 if gone(self.connection) else dribble(self, LARGE, 0.15)
            note(self.command, path, f"blocks={blocks}")
            return
        if path == "/dribble":
            # A whole, slow body: one block a second for forty seconds.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(BLOCK_BYTES * 40))
            self.end_headers()
            dribble(self, BLOCK * 40, 1.0)
            return
        if path == "/large-stream":
            return self.chunked([BLOCK, BLOCK, BLOCK], "application/pdf")
        if path == "/close":
            # No length, no chunking: only the connection closing ends it.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(BYTES)
            self.close_connection = True
            return
        if path == "/close-cut":
            # The same, half sent, then a reset.
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.end_headers()
            self.wfile.write(BYTES[: len(BYTES) // 2])
            self.reset()
            return
        if path == "/chunked-length":
            # Chunked, and a Content-Length one byte past what the chunks
            # carry: a message that may not carry both, and here disagrees.
            return self.chunked(
                [BYTES], "application/pdf", [("Content-Length", str(len(BYTES) + 1))]
            )
        if path == "/late":
            time.sleep(4)
            return self.whole(200, BYTES, "application/pdf")
        if path == "/hang":
            # Accepts the request and never answers it.
            time.sleep(60)
            return self.whole(200, BYTES, "application/pdf")
        return self.whole(404, b"no route", "text/plain")


def serve(address):
    server = ThreadingHTTPServer((address, PORT), Handler)
    server.daemon_threads = True
    return server


def main():
    if PORT <= 0:
        raise SystemExit("WEBPROBE_SERVE_PORT is not set or is not a port")
    first = serve("127.0.0.1")
    second = serve("127.0.0.2")
    threading.Thread(target=second.serve_forever, daemon=True).start()
    # A third listener, on another port of the first address, for a
    # redirect that changes the port and nothing else.
    global SECOND_PORT
    third = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    third.daemon_threads = True
    SECOND_PORT = third.server_address[1]
    threading.Thread(target=third.serve_forever, daemon=True).start()
    first.serve_forever()


if __name__ == "__main__":
    main()
