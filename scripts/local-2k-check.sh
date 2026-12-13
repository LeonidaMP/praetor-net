#!/usr/bin/env bash
# 2,000-bot check at the production 2,048 session cap.
set -uo pipefail
cd "$(dirname "$0")/.."

OUT=out
PORT=49252
mkdir -p "$OUT"

if [ ! -f keys/server.key ] || [ ! -f keys/server.pub ]; then
  ./target/release/pnet-server keygen --out keys
fi

./target/release/pnet-server serve \
  --key keys/server.key \
  --port "$PORT" \
  --sessions 2048 \
  --protocol game \
  --snap-threads 4 \
  --seconds 130 \
  --progression "$OUT/local2k-progression.json" \
  --report "$OUT/local2k-server.json" \
  --quiet > "$OUT/local2k-server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1

./target/release/pnet-load \
  --server "127.0.0.1:$PORT" \
  --public-key keys/server.pub \
  --clients 2000 \
  --threads 4 \
  --protocol game \
  --seconds 90 \
  --rate 10 \
  --report "$OUT/local2k-load.json" > "$OUT/local2k-load.log" 2>&1
LOAD=$?

wait $SPID || true
trap - EXIT
echo "load exit: $LOAD"
exit "$LOAD"
