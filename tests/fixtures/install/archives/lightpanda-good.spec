# A bare lightpanda executable, as its releases ship.
raw #!/bin/sh\nif [ "$1" = version ]; then echo "@VERSION@"; exit 0; fi\nexit 3\n
