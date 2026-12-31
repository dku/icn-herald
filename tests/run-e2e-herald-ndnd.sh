#!/bin/bash
# HERALD end-to-end test over a stock ndnd forwarder with the Go pair.
# Phase 1: subscriber follows notifications to the target seq.
# Phase 2: a late subscriber bootstraps via the discovery alias alone.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK=/tmp/ndn-herald
SOCK="$WORK/ndnd.sock"
DATASET="/dku/blog/post"
GROUP="demo"
EPOCH=1
COUNT=8
INTERVAL_MS=250

mkdir -p "$WORK"
pkill -f "ndn-herald" 2>/dev/null || true
pkill -f "herald-pub" 2>/dev/null || true
pkill -f "herald-sub" 2>/dev/null || true
rm -f "$SOCK" "$WORK"/herald-*.log
sleep 0.3

cleanup() {
  kill "$NDND_PID" "$PUB_PID" 2>/dev/null || true
  pkill -f "herald-pub" 2>/dev/null || true
  pkill -f "herald-sub" 2>/dev/null || true
}
trap cleanup EXIT
NDND_PID=""
PUB_PID=""

cat > "$WORK/ndnd-herald.json" <<EOF
{
  "core": { "log_level": "TRACE" },
  "faces": {
    "unix": { "socket_path": "$SOCK" },
    "udp": { "enabled_unicast": false, "enabled_multicast": false },
    "websocket": { "enabled": false }
  },
  "fw": { "threads": 2 }
}
EOF

(cd "$REPO/ndn-go" && go build -o "$WORK/herald-pub" ./cmd/herald-pub)
(cd "$REPO/ndn-go" && go build -o "$WORK/herald-sub" ./cmd/herald-sub)

# Any NDNd forwarder works (HERALD needs no forwarder changes); reuse an
# existing binary when present.
NDND_BIN="${NDND_BIN:-/Users/dku/Documents/ndn-reflexive/apps-go/ndnd}"
if [ ! -x "$NDND_BIN" ]; then
  echo "FAIL: no ndnd binary at $NDND_BIN (set NDND_BIN)"
  exit 1
fi

echo "== starting ndnd =="
"$NDND_BIN" fw run "$WORK/ndnd-herald.json" > "$WORK/ndnd.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: ndnd socket"; cat "$WORK/ndnd.log"; exit 1; }

echo "== starting Go HERALD publisher =="
"$WORK/herald-pub" "$SOCK" "$DATASET" "$GROUP" "$EPOCH" "$COUNT" "$INTERVAL_MS" \
  > "$WORK/pub.log" 2>&1 &
PUB_PID=$!
for i in $(seq 1 50); do
  grep -q "HERALD-PUB-READY" "$WORK/pub.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "HERALD-PUB-READY" "$WORK/pub.log" || { echo "FAIL: pub did not start"; cat "$WORK/pub.log"; exit 1; }
PUBKEY=$(grep -o "HERALD-PUB-PUBKEY: [0-9a-f]*" "$WORK/pub.log" | cut -d' ' -f2)

echo "== phase 1: subscriber follows notifications =="
"$WORK/herald-sub" "$SOCK" "$DATASET" "$PUBKEY" "" "$COUNT" > "$WORK/sub1.log" 2>&1
SUB1_STATUS=$?

sleep 1.0

echo "== phase 2: late subscriber bootstraps via discovery =="
"$WORK/herald-sub" "$SOCK" "$DATASET" "$PUBKEY" "" "$COUNT" > "$WORK/sub2.log" 2>&1
SUB2_STATUS=$?

sleep 0.3
kill "$PUB_PID" 2>/dev/null || true
kill "$NDND_PID" 2>/dev/null || true
sleep 0.3

echo "== sub1 output =="; cat "$WORK/sub1.log"
echo "== sub2 output =="; cat "$WORK/sub2.log"

PASS=1
check() {
  local what="$1" pattern="$2" file="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    echo "OK: $what"
  else
    echo "FAIL: $what (pattern: $pattern)"
    PASS=0
  fi
}

check "publisher released 8 releases"  "HERALD-PUB: released seq= 8" "$WORK/pub.log"
check "sub1 completed"                 "HERALD-DONE: seq= 8"         "$WORK/sub1.log"
check "sub1 discovered"                "HERALD-SUB: discovered"      "$WORK/sub1.log"
check "sub1 received notifications"    "HERALD-UPDATE: seq= 8"       "$WORK/sub1.log"
check "sub2 completed"                 "HERALD-DONE: seq= 8"         "$WORK/sub2.log"
check "sub2 bootstrap saw seq 8"       "HERALD-SUB: discovered seq= 8" "$WORK/sub2.log"
check "forwarder carried state data"   "Sending Data"                "$WORK/ndnd.log"

[ "$SUB1_STATUS" -eq 0 ] || { echo "FAIL: sub1 exit $SUB1_STATUS"; PASS=0; }
[ "$SUB2_STATUS" -eq 0 ] || { echo "FAIL: sub2 exit $SUB2_STATUS"; PASS=0; }

if [ "$PASS" -eq 1 ]; then
  echo "E2E-HERALD-NDND: PASS"
  exit 0
else
  echo "E2E-HERALD-NDND: FAIL"
  echo "== ndnd log tail =="
  tail -30 "$WORK/ndnd.log"
  exit 1
fi
