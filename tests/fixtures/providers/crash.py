#!/usr/bin/env python3
"""The crash fixture provider: exits before its hello, or — told
`mid-call` — after it, on the first call it takes. Either way it writes the
value it was handed, where it was handed one."""
import json
import os
import sys

if len(sys.argv) > 1 and sys.argv[1] == "mid-call":
    print(json.dumps({"v": 1, "type": "hello", "provider": "crash",
                      "ops": ["echo"]}), flush=True)
    for line in sys.stdin:
        sys.exit(1)
print("x" * 285, "login failed for", os.environ.get("CRASH_KEY", "no one"), file=sys.stderr)
sys.exit(3)
