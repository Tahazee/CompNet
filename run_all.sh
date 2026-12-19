#!/usr/bin/env bash
# Live demo of both lab parts. Writes to demo_output/ so the report's
# canonical outputs in report/outputs/ are left untouched.
set -u
cd "$(dirname "$0")"
mkdir -p demo_output
PIDS=""

cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

echo "=== Tests ==="
python3 tests/test_project.py || exit 1

echo
echo "=== Part 1: TCP web server on port 6789 ==="
python3 src/web_server.py --port 6789 > demo_output/web_server.log 2>&1 &
PIDS="$PIDS $!"
sleep 1
curl -s -i http://127.0.0.1:6789/             | head -n 6 | tee demo_output/curl_200.txt
curl -s -i http://127.0.0.1:6789/missing.html | head -n 6 | tee demo_output/curl_404.txt
if command -v google-chrome >/dev/null 2>&1; then
  google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars \
    --user-data-dir=/tmp/opencode/chrome-demo --window-size=1280,950 \
    --screenshot=demo_output/browser_index.png http://127.0.0.1:6789/ >/dev/null 2>&1 || true
  echo "(browser screenshot: demo_output/browser_index.png)"
fi
kill %1 2>/dev/null || true; sleep 0.5

echo
echo "=== Part 2: UDP pinger (10 pings, 30% simulated loss, seed 9) ==="
python3 src/udp_pinger_server.py --loss 0.3 --seed 9 > demo_output/udp_server.log 2>&1 &
PIDS="$PIDS $!"
sleep 1
python3 src/udp_pinger_client.py | tee demo_output/udp_pinger_client.txt

echo
echo "Demo finished. Logs are in demo_output/"
