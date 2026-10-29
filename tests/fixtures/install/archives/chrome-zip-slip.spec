# A member whose name climbs out of the extraction directory.
file chrome-@PLATFORM@/ABOUT 644 Google Chrome\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
file chrome-@PLATFORM@/../../../../escaped 644 escaped
