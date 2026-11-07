#!/usr/bin/env python3
"""The bad-json fixture provider: answers hello, then a line no wire
parser accepts."""
import json
import sys

print(json.dumps({"v": 1, "type": "hello", "provider": "bad-json",
                  "ops": ["echo"]}), flush=True)
for line in sys.stdin:
    print("this is not json {{{", flush=True)
