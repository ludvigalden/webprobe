#!/usr/bin/python3
# A provider standing in for one that speaks and then never answers.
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
print('{"v":1,"type":"hello","provider":"inbox","ops":["otp"]}', flush=True)
for line in sys.stdin:
    pass
time.sleep(120)
