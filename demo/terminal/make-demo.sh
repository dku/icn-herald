#!/bin/bash
# Records the HERALD terminal demo and renders the GIF:
#   demo/terminal/make-demo.sh
# Requires asciinema and agg on PATH.
set -euo pipefail
cd "$(dirname "$0")"
CAST="herald-demo.cast"
GIF="herald-demo.gif"
chmod +x nobanner.sh

SHELL="$PWD/nobanner.sh" asciinema rec --overwrite -c "bash record.sh $CAST" "$CAST"
agg --theme monokai --font-size 14 "$CAST" "$GIF"
echo "wrote $GIF ($(du -h "$GIF" | cut -f1)) and $CAST"
