#!/usr/bin/python3
# A serve command standing in for a site server: it records the mask it
# started with, then serves until it is stopped at the run's end.
import os, signal, sys, time

HERE = os.path.dirname(os.path.realpath(__file__))


def note(text):
    with open(os.path.join(HERE, "hits.log"), "a") as held:
        held.write(text + "\n")


START = time.monotonic()
mask = [line.split()[1] for line in open("/proc/self/status") if line.startswith("SigBlk:")][0]
facts = ["mask " + mask]
# Each of the three signals, sent to this process with a handler set: a
# child that inherited webprobe's blocked mask never takes it.
for name in ("SIGINT", "SIGHUP", "SIGTERM"):
    got = []
    signal.signal(getattr(signal, name), lambda signum, frame: got.append(signum))
    os.kill(os.getpid(), getattr(signal, name))
    until = time.monotonic() + 0.5
    while not got and time.monotonic() < until:
        time.sleep(0.01)
    facts.append("self %s %s" % (name, "at once" if got else "blocked"))
note(" ".join(facts))


def on_term(signum, frame):
    note("term after %d ms" % round((time.monotonic() - START) * 1000))
    sys.exit(0)


signal.signal(signal.SIGTERM, on_term)
import http.server

port = int(os.environ["WEBPROBE_SERVE_PORT"])


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", port), Quiet).serve_forever()
