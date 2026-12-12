#!/usr/bin/env bash
# Multi-shard scale test (Linux or Git Bash).
#
# One rendezvous registry that plans the cell map, SHARDS pnet-server shards
# (compact world, prioritized snapshots, border handoff, ghosts, edge-event
# test generator) and one pnet-load swarm with a dense crowd, fast movers and
# spread-out players. Every process logs to $OUT; scripts/shard-audit.py then
# checks the run: handoffs, claims, exactly-once edge events, split brain,
# and what the players saw (corrections, snaps, state age).
set -euo pipefail
cd "$(dirname "$0")/.."

SHARDS=${SHARDS:-4}
CLIENTS=${CLIENTS:-1200}
# COUNT,X,Z,RADIUS: a crowd in one district.
HOTSPOT=${HOTSPOT:-800,-500,-500,60}
# COUNT,SPEED: vehicles on long circles that cross cell borders.
MOVERS=${MOVERS:-150,25}
SPREAD=${SPREAD:-900}
DURATION=${DURATION:-60}
THREADS=${THREADS:-8}
BLASTS=${BLASTS:-2}
DAMAGE=${DAMAGE:-5}
OUT=${OUT:-out/shard-scale}
BASE=${BASE:-40100}
RV_PORT=$((BASE - 20))

mkdir -p "$OUT"
rm -f "$OUT"/audit-*.jsonl "$OUT"/server-*.json "$OUT"/server-*.log "$OUT"/load.json "$OUT"/load.log
[ "${SKIP_BUILD:-0}" = 1 ] || cargo build --release -p pnet-server -p pnet-load
BIN=./target/release
KEYS="$OUT/keys"
mkdir -p "$KEYS"
[ -f "$KEYS/server.key" ] || "$BIN/pnet-server" keygen --out "$KEYS" > /dev/null
for i in $(seq 1 "$SHARDS"); do
  [ -f "$KEYS/handoff-$i.key" ] || "$BIN/pnet-server" handoff-keygen --out "$KEYS/handoff-$i" > /dev/null
done

PIDS=()
cleanup() { for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT

echo "[shard-scale] rendezvous on 127.0.0.1:$RV_PORT (cell planner on)"
RUST_LOG=info "$BIN/pnet-server" rendezvous --bind 127.0.0.1 --port "$RV_PORT" --cells \
  --cells-plan-ms 2000 --cells-cooldown-ms 8000 --cells-halo 160 --cells-margin 8 \
  > "$OUT/rendezvous.log" 2>&1 &
PIDS+=($!)
sleep 0.5

LIFETIME=$((DURATION + 25))
for i in $(seq 1 "$SHARDS"); do
  TRUST=()
  for j in $(seq 1 "$SHARDS"); do
    [ "$i" = "$j" ] || TRUST+=(--handoff-trust "$j=$KEYS/handoff-$j.pub")
  done
  RUST_LOG=info "$BIN/pnet-server" serve \
    --protocol compact --bind 127.0.0.1 --port $((BASE + i)) \
    --key "$KEYS/server.key" --sessions 4096 --snap-threads 2 --handshake-workers 2 \
    --priority-snapshots --interest-radius 150 --interest-members 64 --interest-budget 24 \
    --region shard-test --shard-id "$i" --shard-rendezvous "127.0.0.1:$RV_PORT" \
    --shard-control "127.0.0.1:$((BASE + 100 + i))" --shard-mesh "127.0.0.1:$((BASE + 200 + i))" \
    --handoff-key "$KEYS/handoff-$i.key" "${TRUST[@]}" \
    --shard-audit "$OUT/audit-$i.jsonl" --edge-test-blasts "$BLASTS" --edge-test-damage "$DAMAGE" \
    --progression "$OUT/progression-$i.json" --audit-log "$OUT/admin-audit-$i.log" --mods-dir "$OUT/no-mods" \
    --seconds "$LIFETIME" --report "$OUT/server-$i.json" > "$OUT/server-$i.log" 2>&1 &
  PIDS+=($!)
done

# Wait until the registry lists every shard and has laid the cells out.
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$RV_PORT/v1/cells?region=shard-test" -o "$OUT/cells-start.json" 2>/dev/null \
     && python3 -c "import json,sys; v=json.load(open('$OUT/cells-start.json')); sys.exit(0 if len(v['shards'])>=$SHARDS and len({c['owner'] for c in v['map']['cells']})>=$SHARDS else 1)"; then
    break
  fi
  sleep 0.5
done
echo "[shard-scale] $SHARDS shards registered; cells: $(python3 -c "import json; v=json.load(open('$OUT/cells-start.json')); print(len(v['map']['cells']), 'epoch', v['epoch'])")"

echo "[shard-scale] $CLIENTS bots for ${DURATION}s: crowd $HOTSPOT, movers $MOVERS, the rest spread over +-${SPREAD} m"
set +e
"$BIN/pnet-load" --server "127.0.0.1:$((BASE + 1))" --public-key "$KEYS/server.pub" \
  --clients "$CLIENTS" --threads "$THREADS" --seconds "$DURATION" --rate 10 \
  --priority --directory "127.0.0.1:$RV_PORT" --region shard-test \
  --hotspot "$HOTSPOT" --movers "$MOVERS" --spread "$SPREAD" \
  --min-hz 5 --min-sync-pct 90 --report "$OUT/load.json" > "$OUT/load.log" 2>&1
LOAD=$?
set -e
# When the bots stopped: transfers that began just before this could not finish.
python3 -c "import time; print(int(time.time() * 1000))" > "$OUT/load-end-ms"
curl -fsS "http://127.0.0.1:$RV_PORT/v1/cells?region=shard-test" -o "$OUT/cells-end.json" || true

# The shards stop by themselves (--seconds) and write their reports.
for i in $(seq 1 "$SHARDS"); do wait "${PIDS[$i]}" 2>/dev/null || true; done
kill "${PIDS[0]}" 2>/dev/null || true
trap - EXIT
echo "[shard-scale] load exit $LOAD"
python3 scripts/shard-audit.py "$OUT" "$SHARDS"
