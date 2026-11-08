# A playwright WebKit build as the zip lays it out: no top directory,
# the launcher script at the archive root beside the bundled browser.
file pw_run.sh 755 #!/bin/sh\necho "WPE WebKit @VERSION@ (unknown)"\n
dir minibrowser-wpe/bin/
file minibrowser-wpe/bin/MiniBrowser 755 fixture-browser
