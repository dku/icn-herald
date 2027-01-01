#!/bin/bash
# HERALD live demo: one stock ndnd forwarder (no changes), a Go publisher
# (unix face), an icn-clj subscriber (UDP face) following one-way
# notifications, then a late joiner bootstrapping via discovery alone.
#
# Runs standalone (paced for viewing) or as the bottom pane of the
# recording layout (record.sh). Logs land in $WORK (default
# /tmp/ndn-herald-demo). Only test ports are used (16367/16369); the
# ndnd developer ports 6363/9696 are never touched.
set -u

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${WORK:-/tmp/ndn-herald-demo}"
SOCK="$WORK/ndnd.sock"
NDND_BIN="${NDND_BIN:-$HOME/Documents/ndn-reflexive/apps-go/ndnd}"
NDND_PORT=16367
CLJ_SUB_PORT=16369
DATASET="${DATASET:-/dku/herald}"
GROUP=demo
EPOCH=1
COUNT=10
INTERVAL_MS=600
CLJ="clojure -J-Djava.net.preferIPv4Stack=true"

BOLD="$(printf '\033[1m')"; CYAN="$(printf '\033[36m')"
GREEN="$(printf '\033[32m')"; YELLOW="$(printf '\033[33m')"
RESET="$(printf '\033[0m')"
stage() { printf "\n${BOLD}${CYAN}== %s ==${RESET}\n\n" "$1"; }
note()  { printf "${YELLOW}%s${RESET}\n" "$1"; }
donef() { printf "${GREEN}%s${RESET}\n" "$1"; }

mkdir -p "$WORK"
for p in $NDND_PORT $CLJ_SUB_PORT; do
  for pid in $(lsof -tiUDP:$p 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
done
rm -f "$SOCK" "$WORK"/*.log
sleep 0.3

NDND_PID=""; PUB_PID=""; SUB1_PID=""; SUB2_PID=""
cleanup() {
  kill "$NDND_PID" "$PUB_PID" "$SUB1_PID" "$SUB2_PID" 2>/dev/null || true
}
trap cleanup EXIT

stage "HERALD/1 demo: dataset sync at release granularity"
note "one unmodified ndnd forwarder - a Go publisher - an icn-clj subscriber"
note "HERALD needs no forwarder changes; state objects are ordinary Data"
sleep 2

[ -x "$NDND_BIN" ] || { echo "no ndnd binary at $NDND_BIN (set NDND_BIN)"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$WORK/herald-pub" ./cmd/herald-pub) >/dev/null || exit 1

stage "starting the forwarder (ndnd, unmodified)"
cat > "$WORK/ndnd.json" <<EOF
{ "core": { "log_level": "TRACE" },
  "faces": { "unix": { "socket_path": "$SOCK" },
             "udp": { "enabled_unicast": true, "port_unicast": $NDND_PORT,
                      "enabled_multicast": false },
             "tcp": { "enabled": false },
             "websocket": { "enabled": false } },
  "fw": { "threads": 2 } }
EOF
"$NDND_BIN" fw run "$WORK/ndnd.json" > "$WORK/ndnd.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "FAIL: ndnd socket"; cat "$WORK/ndnd.log"; exit 1; }
sleep 1

stage "publisher (Go): one signed state record per release"
note "each release: sign the record - store it - send a one-way signed"
note "notification Interest to the dataset's sync prefix (no Data reply)"
"$WORK/herald-pub" "$SOCK" "$DATASET" "$GROUP" "$EPOCH" "$COUNT" "$INTERVAL_MS" \
  > "$WORK/pub.log" 2>&1 &
PUB_PID=$!
for i in $(seq 1 50); do
  grep -q "HERALD-PUB-READY" "$WORK/pub.log" 2>/dev/null && break
  sleep 0.1
done
PUBKEY=$(grep -o "HERALD-PUB-PUBKEY: [0-9a-f]*" "$WORK/pub.log" | cut -d' ' -f2)
sleep 1.5

stage "subscriber (icn-clj): boots via discovery, follows notifications"
note "registers the sync prefix, discovers the current state, then follows"
note "every state: Ed25519 signature - anti-rollback - history chain - apply"
NDN_CLIENT_TRANSPORT="unix://$SOCK" "$NDND_BIN" fw route-add \
  prefix="$DATASET/_sync" face="udp4://127.0.0.1:$CLJ_SUB_PORT" \
  > "$WORK/route.log" 2>&1
( cd "$REPO/clj" && eval "$CLJ -M:herald-sub $CLJ_SUB_PORT 127.0.0.1 $NDND_PORT $DATASET $PUBKEY $COUNT" ) \
  > "$WORK/sub.log" 2>&1 &
SUB1_PID=$!
sleep 6
for i in $(seq 1 60); do
  grep -q "HERALD-DONE: seq= $COUNT" "$WORK/sub.log" 2>/dev/null && break
  sleep 0.2
done
grep -q "HERALD-DONE: seq= $COUNT" "$WORK/sub.log" \
  && donef "subscriber caught up to seq $COUNT (verified each state)"
sleep 1

stage "late joiner: bootstrap through the discovery alias alone"
note "no held state, publisher finished: /_sync/latest names the current"
note "state; the subscriber verifies the whole history chain in one walk"
( cd "$REPO/clj" && eval "$CLJ -M:herald-sub $CLJ_SUB_PORT 127.0.0.1 $NDND_PORT $DATASET $PUBKEY 0" ) \
  >> "$WORK/sub.log" 2>&1 &
SUB2_PID=$!
sleep 8
kill "$SUB2_PID" 2>/dev/null || true
sleep 1

stage "what the forwarder did"
note "notification Interests routed by FIB like any Interest:"
grep "params-sha256" "$WORK/ndnd.log" | grep "$DATASET" | head -2 \
  | sed 's/.*\(name=.*\)/\1/' || true
note "state objects served as ordinary cacheable Data:"
grep "Sending Data" "$WORK/ndnd.log" | grep "_sync/v" | head -2 \
  | sed 's/.*\(name=.*\)/\1/' || true
sleep 3

cleanup
# In recording mode the scenario is the last thing in the tmux session:
# end it so the recorder's attach returns.
[ "${RECORDING:-0}" = "1" ] && tmux kill-session -t herald-demo 2>/dev/null || true
exit 0
