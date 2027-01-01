#!/bin/sh
# macOS /bin/bash prints a deprecation banner on interactive startup;
# asciinema's recording shell is interactive, so point SHELL at this
# wrapper to keep the banner out of the recording.
exec env BASH_SILENCE_DEPRECATION_WARNING=1 /bin/bash "$@"
