# A build whose branding file names no known branding.
file chrome-@PLATFORM@/ABOUT 644 Chromium\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
