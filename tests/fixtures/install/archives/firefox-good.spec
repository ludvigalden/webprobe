# A playwright Firefox build as the zip lays it out: the top firefox/
# directory with the binary and a library beside it.
dir firefox/
file firefox/firefox 755 #!/bin/sh\necho "Mozilla Firefox @VERSION@"\n
file firefox/libxul.so 644 fixture-library
