# A well-formed headless shell: the branding file, the shell binary and
# a resource directory, laid out exactly as the Chrome for Testing
# archive lays it out.
dir chrome-headless-shell-@PLATFORM@/
file chrome-headless-shell-@PLATFORM@/ABOUT 644 Google Chrome\n\nfixture build\n
file chrome-headless-shell-@PLATFORM@/chrome-headless-shell 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
dir chrome-headless-shell-@PLATFORM@/locales/
file chrome-headless-shell-@PLATFORM@/locales/en-US.pak 644 fixture
