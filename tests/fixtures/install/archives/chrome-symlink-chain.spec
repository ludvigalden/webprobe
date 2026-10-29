# A symlink that only escapes through another symlink: each looks
# contained on its own.
file chrome-@PLATFORM@/ABOUT 644 Google Chrome\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
dir chrome-@PLATFORM@/a/b/
link chrome-@PLATFORM@/up a/b
link chrome-@PLATFORM@/hop up/../../..
