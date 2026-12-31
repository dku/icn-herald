#!/bin/bash
# HERALD mixed-stack interop: icn-clj <-> Go, both directions, over an ndnd
# forwarder (HERALD needs no forwarder changes).
#
#   Direction 1: Go publisher (Ed25519) -> icn-clj subscriber (raw Ed25519)
#   Direction 2: icn-clj publisher (Ed25519) -> Go subscriber
#
# The Go apps are the reference implementation from this repository
# (ndn-go/cmd); the icn-clj apps run from clj/ with the icn-clj library
# (git dependency in clj/deps.edn). Each direction runs on its own NDNd
# instance (Unix socket + a dedicated UDP listener); UDP 16367/16368/16369
# and the socket under /tmp are reclaimed first; NDNd's dev ports 6363/9696
# are never touched.
#
# Usage: tests/run-herald-clj-interop.sh [NDND_ROOT]
#   NDND_ROOT defaults to $HOME/Documents/ndn-reflexive/ndnd (an ndnd source
#   checkout); go and clojure must be on PATH.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"   # icn-herald checkout
NDND_ROOT="${1:-${NDND_ROOT:-$HOME/Documents/ndn-reflexive/ndnd}}"
WORK=/tmp/ndn-herald-clj
SOCK="$WORK/ndnd.sock"
CONF="$WORK/ndnd.json"
NDND_PORT=16367
CLJ_PUB_PORT=16368
CLJ_SUB_PORT=16369
NDND_BIN="$WORK/ndnd"
GO_PUB_BIN="$WORK/go-herald-pub"
GO_SUB_BIN="$WORK/go-herald-sub"
CLJ="clojure -J-Djava.net.preferIPv4Stack=true"

mkdir -p "$WORK"

NDND_PID=""
GO_APP_PID=""
CLJ_PID=""
cleanup() {
  [ -n "$NDND_PID" ] && kill "$NDND_PID" 2>/dev/null || true
  [ -n "$GO_APP_PID" ] && kill "$GO_APP_PID" 2>/dev/null || true
  [ -n "$CLJ_PID" ] && kill "$CLJ_PID" 2>/dev/null || true
  pkill -f "ndn-herald-clj/ndnd" 2>/dev/null || true
  pkill -f "ndn-herald-clj/go-herald" 2>/dev/null || true
}
trap cleanup EXIT

# Reclaim the test ports and socket from earlier aborted runs.
for p in $NDND_PORT $CLJ_PUB_PORT $CLJ_SUB_PORT; do
  for pid in $(lsof -tiUDP:$p 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
done
rm -f "$SOCK" "$WORK"/*.log
sleep 0.3

echo "== building (Go: NDNd + reference apps) =="
(cd "$NDND_ROOT" && go build -o "$NDND_BIN" ./cmd/ndnd) \
  || { echo "FAIL: ndnd build (NDND_ROOT=$NDND_ROOT)"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$GO_PUB_BIN" ./cmd/herald-pub) \
  || { echo "FAIL: herald-pub build"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$GO_SUB_BIN" ./cmd/herald-sub) \
  || { echo "FAIL: herald-sub build"; exit 1; }

start_ndnd() {
  cat > "$CONF" <<EOF
{
  "core": { "log_level": "TRACE" },
  "faces": {
    "unix": { "socket_path": "$SOCK" },
    "udp": { "enabled_unicast": true, "port_unicast": $NDND_PORT,
             "enabled_multicast": false },
    "tcp": { "enabled": false },
    "websocket": { "enabled": false }
  },
  "fw": { "threads": 2 }
}
EOF
  "$NDND_BIN" fw run "$CONF" > "$WORK/ndnd.log" 2>&1 &
  NDND_PID=$!
  for _ in $(seq 1 50); do
    [ -S "$SOCK" ] && break
    sleep 0.1
  done
  if [ ! -S "$SOCK" ]; then
    echo "FAIL: ndnd did not create the unix socket"
    cat "$WORK/ndnd.log"
    exit 1
  fi
}

stop_ndnd() {
  [ -n "$NDND_PID" ] && kill "$NDND_PID" 2>/dev/null || true
  [ -n "$NDND_PID" ] && wait "$NDND_PID" 2>/dev/null || true
  NDND_PID=""
  rm -f "$SOCK"
  sleep 0.2
}

wait_for() {
  local what="$1" pattern="$2" file="$3"
  for _ in $(seq 1 150); do
    grep -q "$pattern" "$file" 2>/dev/null && return 0
    sleep 0.1
  done
  echo "FAIL: $what did not become ready (pattern: $pattern)"
  cat "$file"
  return 1
}

route_add() {
  NDN_CLIENT_TRANSPORT="unix://$SOCK" "$NDND_BIN" fw route-add \
    prefix="$1" face="udp4://127.0.0.1:$2" > "$WORK/route-add.log" 2>&1 \
    || { echo "FAIL: route-add $1"; cat "$WORK/route-add.log"; exit 1; }
}

PASS=1
check() {
  local what="$1" pattern="$2" file="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    echo "  OK: $what"
  else
    echo "  FAIL: $what (pattern: $pattern)"
    PASS=0
  fi
}

# ---------------------------------------------------------------------------
# Direction 1: Go publisher -> icn-clj subscriber
# ---------------------------------------------------------------------------
DS_B="/dku/herald/go-pub"
GROUP="demo"
EPOCH=1
COUNT=8
INTERVAL_MS=200

echo "== Direction 1: Go publisher -> icn-clj subscriber =="
start_ndnd

"$GO_PUB_BIN" "$SOCK" "$DS_B" "$GROUP" "$EPOCH" "$COUNT" "$INTERVAL_MS" \
  > "$WORK/go-pub.log" 2>&1 &
GO_APP_PID=$!
wait_for "Go publisher" "HERALD-PUB-READY" "$WORK/go-pub.log" || { stop_ndnd; exit 1; }
PUBKEY=$(grep -o "HERALD-PUB-PUBKEY: [0-9a-f]*" "$WORK/go-pub.log" | cut -d' ' -f2)

route_add "$DS_B/_sync" "$CLJ_SUB_PORT"

( cd "$REPO/clj" && eval "$CLJ -M:herald-sub $CLJ_SUB_PORT 127.0.0.1 $NDND_PORT $DS_B $PUBKEY $COUNT" ) \
  > "$WORK/clj-sub.log" 2>&1
CLJ_SUB_STATUS=$?
kill "$GO_APP_PID" 2>/dev/null || true; GO_APP_PID=""
stop_ndnd

echo "  -- subscriber (icn-clj) --"
cat "$WORK/clj-sub.log"
echo "  -- publisher (Go) --"
cat "$WORK/go-pub.log"

[ "$CLJ_SUB_STATUS" -eq 0 ] || { echo "FAIL: icn-clj subscriber exit status $CLJ_SUB_STATUS"; PASS=0; }
check "Go publisher released $COUNT releases" "HERALD-PUB: released seq= $COUNT" "$WORK/go-pub.log"
check "icn-clj subscriber discovered" "HERALD-SUB: discovered" "$WORK/clj-sub.log"
check "icn-clj subscriber validated Go-signed states" "HERALD-UPDATE: seq= $COUNT" "$WORK/clj-sub.log"
check "icn-clj subscriber completed" "HERALD-DONE: seq= $COUNT" "$WORK/clj-sub.log"
if grep -q "HERALD-SUB-FAILED" "$WORK/clj-sub.log" 2>/dev/null; then
  echo "  FAIL: icn-clj subscriber reported failures"
  PASS=0
else
  echo "  OK: icn-clj subscriber reported no failures"
fi

# ---------------------------------------------------------------------------
# Direction 2: icn-clj publisher -> Go subscriber
# ---------------------------------------------------------------------------
DS_A="/dku/herald/clj-pub"
COUNT=8
INTERVAL_MS=400

echo "== Direction 2: icn-clj publisher -> Go subscriber =="
start_ndnd

( cd "$REPO/clj" && eval "$CLJ -M:herald-pub $CLJ_PUB_PORT 127.0.0.1 $NDND_PORT $DS_A $GROUP $EPOCH $COUNT $INTERVAL_MS" ) \
  > "$WORK/clj-pub.log" 2>&1 &
CLJ_PID=$!
wait_for "icn-clj publisher" "HERALD-PUB-READY" "$WORK/clj-pub.log" || { stop_ndnd; exit 1; }
PUBKEY=$(grep -o "HERALD-PUB-PUBKEY: [0-9a-f]*" "$WORK/clj-pub.log" | cut -d' ' -f2)

route_add "$DS_A/_sync" "$CLJ_PUB_PORT"

"$GO_SUB_BIN" "$SOCK" "$DS_A" "$PUBKEY" "" "$COUNT" > "$WORK/go-sub.log" 2>&1
GO_SUB_STATUS=$?
kill "$CLJ_PID" 2>/dev/null || true; CLJ_PID=""
stop_ndnd

echo "  -- subscriber (Go) --"
cat "$WORK/go-sub.log"
echo "  -- publisher (icn-clj) --"
cat "$WORK/clj-pub.log"

[ "$GO_SUB_STATUS" -eq 0 ] || { echo "FAIL: Go subscriber exit status $GO_SUB_STATUS"; PASS=0; }
check "icn-clj publisher released $COUNT releases" "HERALD-PUB: released seq= $COUNT" "$WORK/clj-pub.log"
check "Go subscriber validated icn-clj-signed states" "HERALD-UPDATE: seq= $COUNT" "$WORK/go-sub.log"
check "Go subscriber completed" "HERALD-DONE: seq= $COUNT" "$WORK/go-sub.log"

if [ "$PASS" -eq 1 ]; then
  echo "HERALD-CLJ-INTEROP: PASS"
  exit 0
else
  echo "HERALD-CLJ-INTEROP: FAIL"
  echo "== ndnd log (tail) =="
  tail -40 "$WORK/ndnd.log"
  exit 1
fi
