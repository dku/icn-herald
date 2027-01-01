#!/bin/bash
# Records the HERALD terminal demo: three tmux panes (Go publisher log,
# icn-clj subscriber log, demo scenario) driven by scenario.sh, captured
# with asciinema and rendered to a GIF with agg.
#
# Usage:  demo/terminal/record.sh [out.cast] [out.gif]
# Run it under asciinema for the cast:
#   asciinema rec --overwrite -c "bash demo/terminal/record.sh" demo/terminal/herald-demo.cast
set -euo pipefail
cd "$(dirname "$0")"
export WORK=/tmp/ndn-herald-demo
CAST="${1:-herald-demo.cast}"
GIF="${2:-herald-demo.gif}"
S="$WORK"

# Clean slate (recording may be re-run). Note: never remove $CAST here -
# asciinema already holds the output file open; unlinking it loses the
# recording. --overwrite handles reuse.
pkill -f "ndn-herald-demo" 2>/dev/null || true
for p in 16367 16369; do
  for pid in $(lsof -tiUDP:$p 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
done
rm -f "$S"/*.log
sleep 0.3

# Consistent terminal geometry for the recording.
stty cols 122 rows 32 2>/dev/null || true
tmux kill-session -t herald-demo 2>/dev/null || true
tmux new-session -d -s herald-demo -x 122 -y 32
tmux set -g pane-border-status top
tmux set -g pane-border-format ' #{pane_title} '
tmux set -g status off
# Silence the macOS bash deprecation banner in every pane's shell.
tmux set -g default-command 'env BASH_SILENCE_DEPRECATION_WARNING=1 /bin/bash'

# Layout: top-left publisher, top-right subscriber, bottom scenario.
tmux split-window -v -p 55 -t herald-demo:0.0
tmux select-pane -t herald-demo:0.0
tmux split-window -h -p 50 -t herald-demo:0.0

tmux select-pane -T "Go publisher (unix face) - HERALD-PUB milestones" -t herald-demo:0.0
tmux send-keys -t herald-demo:0.0 "while [ ! -f $S/pub.log ]; do sleep 0.2; done; exec tail -F -n 0 $S/pub.log" C-m

tmux select-pane -T "icn-clj subscriber (UDP face) - discovery, updates, DONE" -t herald-demo:0.1
tmux send-keys -t herald-demo:0.1 "while [ ! -f $S/sub.log ]; do sleep 0.2; done; exec tail -F -n 0 $S/sub.log" C-m

tmux select-pane -T "demo" -t herald-demo:0.2
tmux send-keys -t herald-demo:0.2 "RECORDING=1 bash $PWD/scenario.sh" C-m

# Attach: asciinema records everything tmux renders. The scenario ends by
# killing the session, which releases the attach.
tmux attach-session -t herald-demo 2>/dev/null || true

sleep 0.5
pkill -f "ndn-herald-demo" 2>/dev/null || true
echo "recording finished; rendering happens in make-demo.sh (the cast file"
echo "is only written once asciinema exits)"
