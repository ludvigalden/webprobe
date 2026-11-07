#!/usr/bin/env python3
"""The slow fixture provider: answers hello, then sleeps past any
per-call timeout the manifest gave it."""
import json
import sys
import time

print(json.dumps({"v": 1, "type": "hello", "provider": "slow",
                  "ops": ["echo"]}), flush=True)
for line in sys.stdin:
    time.sleep(30)
