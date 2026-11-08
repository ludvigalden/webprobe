#!/usr/bin/env python3
"""The exiting fixture serve command: dies before it is ever ready, so
the readiness gate names the exit instead of a server."""
import sys
import time

time.sleep(0.3)
sys.exit(1)
