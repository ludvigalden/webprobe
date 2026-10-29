# A file written below a symlinked directory would land wherever the
# symlink points.
file chrome-@PLATFORM@/ABOUT 644 Google Chrome\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
link chrome-@PLATFORM@/dir locales
file chrome-@PLATFORM@/dir/x 644 through
