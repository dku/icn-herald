#!/bin/bash
# HERALD mixed-stack interop over one ndnd forwarder.
# Scenario B: Go producer (Ed25519) -> C++ consumer (raw Ed25519 policy)
# Scenario A: C++ producer (ECDSA) -> Go consumer (SPKI DER validation)
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK=/tmp/ndn-herald
SOCK="$WORK/ndnd.sock"
NDND_BIN="${NDND_BIN:-/Users/dku/Documents/ndn-reflexive/apps-go/ndnd}"
CPP_DIR="$REPO/ndn-cxx"
GO_DIR="$REPO/ndn-go"
DS_A="/dku/interop/a"
DS_B="/dku/interop/b"
GROUP="demo"
EPOCH=1
COUNT=6
INTERVAL_MS=150

mkdir -p "$WORK"
pkill -f "herald-pub" 2>/dev/null || true
pkill -f "herald-sub" 2>/dev/null || true
rm -f "$SOCK" "$WORK"/interop-*.log "$WORK"/interop.cert "$WORK"/interop.der
sleep 0.3

cleanup() {
  kill "$NDND_PID" "$PUB_PID" 2>/dev/null || true
  pkill -f "herald-pub" 2>/dev/null || true
  pkill -f "herald-sub" 2>/dev/null || true
}
trap cleanup EXIT
NDND_PID=""
PUB_PID=""

cat > "$WORK/ndnd-interop.json" <<EOF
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

(cd "$GO_DIR" && go build -o "$WORK/go-pub" ./cmd/herald-pub)
(cd "$GO_DIR" && go build -o "$WORK/go-sub" ./cmd/herald-sub)
"$NDND_BIN" fw run "$WORK/ndnd-interop.json" > "$WORK/ndnd.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: ndnd socket"; exit 1; }

echo "== scenario B: Go pub -> C++ sub =="
"$WORK/go-pub" "$SOCK" "$DS_B" "$GROUP" "$EPOCH" "$COUNT" "$INTERVAL_MS" \
  > "$WORK/go-pub.log" 2>&1 &
PUB_PID=$!
for i in $(seq 1 50); do
  grep -q "HERALD-PUB-READY" "$WORK/go-pub.log" 2>/dev/null && break
  sleep 0.1
done
PUBKEY=$(grep -o "HERALD-PUB-PUBKEY: [0-9a-f]*" "$WORK/go-pub.log" | cut -d' ' -f2)
timeout 20 "$CPP_DIR/build/bin/herald-sub" "unix://$SOCK" "$DS_B" "" "$PUBKEY" "$WORK" "$COUNT" \
  > "$WORK/cpp-sub.log" 2>&1 || true
kill "$PUB_PID" 2>/dev/null || true
sleep 0.3

echo "== scenario A: C++ pub -> Go sub =="
"$CPP_DIR/build/bin/herald-pub" "unix://$SOCK" "$DS_A" "$GROUP" "$EPOCH" "$COUNT" "$INTERVAL_MS" "$WORK/interop.cert" "$WORK/interop.der" unsigned \
  > "$WORK/cpp-pub.log" 2>&1 &
PUB_PID=$!
for i in $(seq 1 50); do
  grep -q "HERALD-PUB-READY" "$WORK/cpp-pub.log" 2>/dev/null && break
  sleep 0.1
done
[ -s "$WORK/interop.der" ] || { echo "FAIL: no SPKI DER written"; cat "$WORK/cpp-pub.log"; exit 1; }
"$WORK/go-sub" "$SOCK" "$DS_A" "" "$WORK/interop.der" "$COUNT" \
  > "$WORK/go-sub.log" 2>&1
GO_SUB_STATUS=$?
kill "$PUB_PID" 2>/dev/null || true
kill "$NDND_PID" 2>/dev/null || true
sleep 0.3

echo "== cpp-sub output =="; cat "$WORK/cpp-sub.log"
echo "== go-sub output =="; cat "$WORK/go-sub.log"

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

check "C++ sub validated Go-signed states" "HERALD-UPDATE: seq= 6" "$WORK/cpp-sub.log"
check "C++ sub completed"                 "HERALD-DONE: seq= 6"   "$WORK/cpp-sub.log"
if grep -q "HERALD-ERROR" "$WORK/cpp-sub.log" 2>/dev/null; then
  echo "FAIL: C++ sub reported validation errors"
  PASS=0
else
  echo "OK: C++ sub reported no validation errors"
fi
check "Go sub validated C++-signed states" "HERALD-DONE: seq= 6" "$WORK/go-sub.log"
[ "$GO_SUB_STATUS" -eq 0 ] || { echo "FAIL: Go sub exit $GO_SUB_STATUS"; PASS=0; }

if [ "$PASS" -eq 1 ]; then
  echo "INTEROP-HERALD: PASS"
  exit 0
else
  echo "INTEROP-HERALD: FAIL"
  tail -20 "$WORK/ndnd.log"
  exit 1
fi
