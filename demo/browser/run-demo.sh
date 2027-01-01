#!/bin/bash
# HERALD browser lab: ndnd (unix + WebSocket face), the demo publisher
# (three datasets: public, confidential, poisoned chain), and a static
# page server. Prints the URL (with the publisher and secret keys) to
# open in a browser. Ctrl-C stops everything.
set -u

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
WORK=/tmp/ndn-herald-browser
SOCK="$WORK/ndnd.sock"
NDND_BIN="${NDND_BIN:-$HOME/Documents/ndn-reflexive/apps-go/ndnd}"
WS_PORT=19697
HTTP_PORT=18084
COUNT="${COUNT:-0}"     # 0 = publish forever (keeps the lab interactive)
INTERVAL_MS="${INTERVAL_MS:-2500}"

mkdir -p "$WORK"
pkill -f "herald-demo-publisher" 2>/dev/null || true
WS_PID=$(lsof -tiTCP:$WS_PORT -sTCP:LISTEN 2>/dev/null || true)
[ -n "$WS_PID" ] && kill "$WS_PID" 2>/dev/null || true
HTTP_PID_OLD=$(lsof -tiTCP:$HTTP_PORT -sTCP:LISTEN 2>/dev/null || true)
[ -n "$HTTP_PID_OLD" ] && kill "$HTTP_PID_OLD" 2>/dev/null || true
rm -f "$SOCK"
sleep 0.3

NDND_PID=""; PUB_PID=""; HTTP_PID=""
cleanup() {
  kill "$NDND_PID" "$PUB_PID" "$HTTP_PID" 2>/dev/null || true
}
trap cleanup EXIT

cat > "$WORK/ndnd.json" <<EOF
{
  "core": { "log_level": "INFO" },
  "faces": {
    "unix": { "socket_path": "$SOCK" },
    "udp": { "enabled_unicast": false, "enabled_multicast": false },
    "websocket": { "enabled": true, "bind": "127.0.0.1", "port": $WS_PORT,
                   "tls_enabled": false, "tls_cert": "", "tls_key": "" }
  },
  "fw": { "threads": 2 }
}
EOF

[ -x "$NDND_BIN" ] || { echo "no ndnd binary at $NDND_BIN (set NDND_BIN)"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$WORK/herald-demo-publisher" ./cmd/herald-demo-publisher) \
  || { echo "publisher build failed"; exit 1; }
(cd "$REPO/demo/browser/web" && npm install --no-audit --no-fund >/dev/null 2>&1 && npm run build) \
  || { echo "web build failed (npm install + esbuild)"; exit 1; }

"$NDND_BIN" fw run "$WORK/ndnd.json" > "$WORK/ndnd.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "ndnd did not start"; cat "$WORK/ndnd.log"; exit 1; }

"$WORK/herald-demo-publisher" -sock "$SOCK" -count "$COUNT" -interval "$INTERVAL_MS" \
  > "$WORK/pub.log" 2>&1 &
PUB_PID=$!
for i in $(seq 1 50); do
  grep -q "HERALD-DEMO-READY" "$WORK/pub.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "HERALD-DEMO-READY" "$WORK/pub.log" || { echo "publisher did not start"; cat "$WORK/pub.log"; exit 1; }
LABKEY=$(grep -o "HERALD-DEMO-LABKEY: [0-9a-f]*" "$WORK/pub.log" | cut -d' ' -f2)
SECRETKEY=$(grep -o "HERALD-DEMO-SECRETKEY: [0-9a-f]*" "$WORK/pub.log" | cut -d' ' -f2)

(cd "$REPO/demo/browser/web" && python3 -m http.server $HTTP_PORT --directory public \
  > "$WORK/http.log" 2>&1) &
HTTP_PID=$!
sleep 0.7

URL="http://localhost:$HTTP_PORT/?ws=ws://127.0.0.1:$WS_PORT&pk=$LABKEY&sk=$SECRETKEY"
echo "============================================================"
echo "HERALD browser lab is running."
echo "ndnd:       ws://127.0.0.1:$WS_PORT (unix $SOCK)"
echo "publisher:  /dku/herald/lab (public), /dku/herald/secret"
echo "            (confidential), /dku/herald/poison (lying, seq >= 3)"
echo "page:       $URL"
echo "  - late join:       fresh consumer state, watch the chain walk"
echo "  - tamper next:     corrupt the next state before verification"
echo "  - hide secret key: watch the confidential chain without the key"
echo "Ctrl-C to stop."
echo "============================================================"

wait
