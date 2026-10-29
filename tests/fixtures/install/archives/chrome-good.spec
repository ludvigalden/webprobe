# A well-formed full build: the branding file, the browser, a resource
# directory and a symlink that stays inside the tree.
dir chrome-@PLATFORM@/
file chrome-@PLATFORM@/ABOUT 644 Google Chrome\n\nfixture build\n
file chrome-@PLATFORM@/chrome 755 #!/bin/sh\nif [ "$1" = --version ]; then echo "Google Chrome for Testing @VERSION@ "; exit 0; fi\nexit 3\n
dir chrome-@PLATFORM@/locales/
file chrome-@PLATFORM@/locales/en-US.pak 644 fixture
link chrome-@PLATFORM@/locale-link locales/en-US.pak
