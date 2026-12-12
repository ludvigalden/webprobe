#!/usr/bin/python3
# A listener on one loopback port, standing in for a server a source
# left running. It writes `listening` once it accepts connections, and
# answers every GET with a body saying so.
import http.server
import os

HERE = os.path.dirname(os.path.realpath(__file__))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"still here\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 43107), Handler)
with open(os.path.join(HERE, "listening"), "w") as held:
    held.write("yes\n")
server.serve_forever()
