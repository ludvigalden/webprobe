# A browser whose version line carries its own cgroup, so the case can
# see that the probe ran inside a grant scope.
file chrome-@PLATFORM@/ABOUT 644 Google Chrome\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\ncase "$(cat /proc/self/cgroup)" in *webprobe.slice/*.scope*) echo "Google Chrome for Testing @VERSION@" ;; *) echo unscoped; exit 9 ;; esac\n
