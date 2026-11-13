#!/usr/bin/env python3
"""The echo fixture provider: answers `echo` with its inputs as one
record, `otp` with a fixed pin, `short` with a two-byte secret, and
`fail` with a well-formed error."""
import json
import sys

print(json.dumps({"v": 1, "type": "hello", "provider": "echo",
                  "ops": ["echo", "otp", "short", "fail"]}), flush=True)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    call = json.loads(line)
    if call.get("type") != "call":
        continue
    op = call.get("op")
    if op == "echo":
        word = " ".join(f"{k}={v}" for k, v in sorted(call.get("input", {}).items()))
        print(json.dumps({"v": 1, "type": "result", "id": call["id"],
                          "ok": True, "value": {"word": word}}), flush=True)
    elif op == "otp":
        print(json.dumps({"v": 1, "type": "result", "id": call["id"],
                          "ok": True, "value": {"pin": "493021"}}), flush=True)
    elif op == "short":
        print(json.dumps({"v": 1, "type": "result", "id": call["id"],
                          "ok": True, "value": "42"}), flush=True)
    else:
        print(json.dumps({"v": 1, "type": "result", "id": call["id"],
                          "ok": False,
                          "error": {"code": "no-echo",
                                    "message": "the echo provider refuses"}}),
              flush=True)
