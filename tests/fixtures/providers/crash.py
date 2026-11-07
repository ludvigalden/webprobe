#!/usr/bin/env python3
"""The crash fixture provider: exits before its hello, or — told
`mid-call` — after it, on the first call it takes."""
import json
import sys

if len(sys.argv) > 1 and sys.argv[1] == "mid-call":
    print(json.dumps({"v": 1, "type": "hello", "provider": "crash",
                      "ops": ["echo"]}), flush=True)
    for line in sys.stdin:
        sys.exit(1)
sys.exit(3)
