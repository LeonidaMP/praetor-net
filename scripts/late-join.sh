#!/usr/bin/env bash
# Late-join regression: a 100-player protocol-8 shard must still welcome a
# 101st player. Before the Welcome cap, the peer roster made the reliable
# frame too large and the late client never synced.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=${OUT:-out}
PORT=${PORT:-39420}
mkdir -p "$OUT"
cargo build --release

if [ ! -f keys/server.key ] || [ ! -f keys/server.pub ]; then
  ./target/release/pnet-server keygen --out keys
fi

./target/release/pnet-server serve \
  --key keys/server.key --port "$PORT" --protocol game \
  --radius 100 --entities 16 --seconds 35 \
  --report "$OUT/late-server.json" > "$OUT/late-server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1

./target/release/pnet-load \
  --server "127.0.0.1:$PORT" --public-key keys/server.pub \
  --protocol game --clients 100 --threads 8 --seconds 8 \
  > "$OUT/late-base.log" 2>&1 &
BASE=$!
sleep 4

./target/release/pnet-load \
  --server "127.0.0.1:$PORT" --public-key keys/server.pub \
  --protocol game --clients 1 --threads 1 --seconds 5 \
  --report "$OUT/late-one.json" > "$OUT/late-one.log" 2>&1
LATE=$?
set +e
wait $BASE
BASE_RC=$?
wait $SPID
trap - EXIT
set -e

if [ "$LATE" -ne 0 ]; then
  echo "FAIL: late client exit $LATE; see $OUT/late-one.log" >&2
  exit 1
fi
grep -q '"welcomed": 1' "$OUT/late-one.json"
grep -q '"synced": 1' "$OUT/late-one.json"
echo "late join ok (base exit $BASE_RC)"
