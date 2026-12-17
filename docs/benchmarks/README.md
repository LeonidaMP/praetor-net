# Benchmark reports

These are the reports from the 8,192-client compact runs and the 2,000-client
real-WAN game run. [open77-vps-2026-12-12.md](open77-vps-2026-12-12.md) measures
`pnet-gns` (pnet as a drop-in GameNetworkingSockets) against Valve's GNS in an
unmodified Open77 deployment, and [../SCALE.md](../SCALE.md#measured) has the
multi-shard test (cells, handoff, ghosts, exactly-once edge events).

| File | Source |
| --- | --- |
| [`load-8192-delta.json`](load-8192-delta.json) | `pnet-load` current build with cookies and delta snapshots |
| [`server-8192-delta.json`](server-8192-delta.json) | `pnet-server` for the current build |
| [`load-8192-final.json`](load-8192-final.json) | `pnet-load` earlier loopback headline |
| [`server-8192-final.json`](server-8192-final.json) | `pnet-server` loopback headline |
| [`wan-8192-load.json`](wan-8192-load.json) | `pnet-load` with 5% loss and 30 ms jitter |
| [`wan-8192-server.json`](wan-8192-server.json) | `pnet-server` for the impaired run |
| [`wan-2000-load.json`](wan-2000-load.json) | `pnet-load` over the public Internet with 5% loss and 30 ms jitter |
| [`wan-2000-server-summary.json`](wan-2000-server-summary.json) | Live-shard counters derived from journald status (no final report) |
| [`wan-2000-server-status.jsonl`](wan-2000-server-status.jsonl) | Raw per-second live-shard status lines |
| [`wan-2000-client-live.jsonl`](wan-2000-client-live.jsonl) | Raw `pnet-load` live samples (150 one-second rows) |
| [`wan-2000-pidstat.txt`](wan-2000-pidstat.txt) | Raw server process CPU samples |
| [`load-8192-summary.json`](load-8192-summary.json) | Derived summary of the four open and token 8,192-client handshake runs |
| [`mixed-8k-9e16t-load.json`](mixed-8k-9e16t-load.json) | 8k mixed, 9 entities, 16 threads: 15.43 Hz |
| [`mixed-8k-10e16t-load.json`](mixed-8k-10e16t-load.json) | 8k mixed, 10 entities, 16 threads: 9.01 Hz |
| [`mixed-8k-24e8t-load.json`](mixed-8k-24e8t-load.json) | 8k mixed, 24 entities, 8 threads: 3,082 synced |
| [`crowd40-v9-load.json`](crowd40-v9-load.json), [`crowd40-v9-server.json`](crowd40-v9-server.json) | Crowd40 baseline, 5 min: v0.10.0 server before protocol 10, 2-core Linux loopback |
| [`crowd40-v10-load.json`](crowd40-v10-load.json), [`crowd40-v10-server.json`](crowd40-v10-server.json) | The same scene and machine on the protocol 10 state wire |
| [`crowd40-mixed-load.json`](crowd40-mixed-load.json), [`crowd40-mixed-server.json`](crowd40-mixed-server.json) | The same scene with 20 protocol 9 and 20 protocol 10 clients on one server |
| [`game-2k-v10-load.json`](game-2k-v10-load.json), [`game-2k-v10-server.json`](game-2k-v10-server.json) | 2,000 game clients, 48 entities, 250 m, same 2-core machine: 19.9 Hz |
| [`game-8k-v10-load.json`](game-8k-v10-load.json), [`game-8k-v10-server.json`](game-8k-v10-server.json) | 8,000 game clients, 24 entities, 80 m, same 2-core machine: all in sync after 3.3 s, 6 Hz (the machine is the limit) |

## Load report fields

`pnet-load` reports per-client handshake time as `handshake_avg_ms`,
`handshake_p50_ms`, `handshake_p95_ms` and `handshake_max_ms`. The clock starts
when the client sends its init and stops at the first Welcome the load loop
reads, so the wait for the next tick is included. `rtt_p50_ms` is the median
RTT, and `snapshot_hz_p50` is the median per-client snapshot rate (the mean is
`snapshot_hz`).

`state_wire` is 10 unless every client used protocol 9. `--v9-clients N` makes N
of the game clients join with protocol 9; a mixed run reports
`snapshot_hz_p50_v9` and `snapshot_hz_p50_v10`. In the server report,
`recv_dropped` counts datagrams the server had to refuse because it was behind.

## Run

```bash
pnet-server serve --key keys/server.key --port 39501 \
  --sessions 8192 --snap-threads 8 --protocol compact \
  --radius 80 --entities 24 --seconds 23 \
  --report out/server-8192-delta.json

pnet-load --server 127.0.0.1:39501 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 20 --rate 10 --report out/load-8192-delta.json
```

The server lifetime is 23 s for a 20 s load. A 60 s lifetime keeps sending
snapshots to sessions until the 20 s idle timeout; that tail is mostly keyframes
and lowers the reported delta share without showing an ACK problem.

## WAN-loss run

```bash
pnet-server serve --key keys/server.key --port 39517 \
  --sessions 8192 --snap-threads 16 --protocol compact \
  --radius 80 --entities 24 --seconds 40 \
  --report out/wan8k-server.json

pnet-load --server 127.0.0.1:39517 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 25 --rate 10 --loss-pct 5 --jitter-ms 30 \
  --report out/wan8k-load.json
```

Result: 8,192/8,192 welcomed and synced, 16.66 Hz delivered, 0 client errors,
3.94% measured loss and 18.51 Hz average send rate. The tick was 26.9-28.7 Hz
under load and 30 Hz after it. See [`docs/CAPACITY.md`](../CAPACITY.md) for the
full table and the controller description.

## 2,000-client real-WAN run

This run used the live official shard over the public Internet. It failed the
15 Hz bar: all 2,000 clients were welcomed, 1,909 synced (95.45%), and the
client averaged 2.39 Hz over the harness run (2.83 Hz after the 65 s join
ramp). The server delivered 3.31 Hz per client over the steady window. See
[`docs/CAPACITY.md`](../CAPACITY.md) for the full result and caveats.

```bash
pnet-load --server <official-host>:49251 --public-key <official-server.pub> \
  --clients 2000 --threads 32 --seconds 150 --protocol game --rate 10 \
  --loss-pct 5 --jitter-ms 30 --report out/wan-2000-load.json
```

## Environment

- Windows, 32 logical cores, 64 GB RAM
- Rust release build, thin LTO
- 8,192 runs: one server process and one load process on the same PC, loopback
- 2,000 run: local load process to the live official VPS shard over the public Internet

## Headline

- 8,192 created, welcomed and synced (current build)
- 17.442 snapshots per second per client (p05 17.05)
- 69.5 ms average RTT, 145 ms p95
- 2,857,735 client snapshots, 3,141,713 server snapshots (92.3% deltas)
- 1,600,803 inputs
- 0 client errors, 0 server send/receive errors, 0 protocol violations
- 28 ms maximum snapshot pass, 100 ms maximum event-loop lag
- 23 s server lifetime, 839 MB out and 192.4 MB in

## Caveats

The headline run is loopback. The WAN run adds 5% loss in both directions and
0-30 ms downstream jitter inside the load client, not a kernel or router
emulator. The clients are synthetic and run on the same machine as the server.
The result proves the stack and the machine, not a home router, a real WAN, a
multi-hour soak or 8,192 human players. The server lifetime includes an idle
tail after the clients stop, so the byte counters are not a steady-state
bandwidth measurement.
