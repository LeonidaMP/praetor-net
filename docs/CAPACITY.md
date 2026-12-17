# Capacity and measurements

## Machine

* Windows 10/11 x64, 32 logical cores, 64 GB RAM.
* Rust 1.98.1, release build, thin LTO.
* The 8,192 runs use one server process and one load process on this PC. All
  traffic is on `127.0.0.1` loopback. Their WAN variant adds client-side loss
  and jitter, not a real Internet path.
* The 2,000 real-WAN run sends from this Windows PC over the public Internet to
  the live official VPS shard. It adds 5% loss and 0-30 ms jitter inside
  `pnet-load` on top of the real path.

## Method

Every simulated client:

1. Binds its own UDP socket.
2. Runs the real PRAETOR NET/1 handshake: X-Wing encapsulation to the pinned
   server key, ephemeral X25519, HKDF, server and client confirmation.
3. Sends a movement sample at 10 Hz with a 29-byte compact input.
4. Decrypts every snapshot and checks that its own authoritative echo is within
   3 m of the position it sent.
5. Counts a peer only if it appeared in a snapshot.

For the WAN variant, `pnet-load` drops 5% of datagrams in both directions and
adds 0-30 ms of downstream jitter. The loss is inside the load client, not a
kernel or router emulator; it still exercises the real ACK path, loss estimate
and per-session pacing in the server.

A client is reported as **welcomed** only after a valid Welcome, and as
**synced** only after its own echo matched. A socket that merely completed a
handshake cannot pass those checks.

When the server is started with `--report`, it writes a final report. The
live official shard runs without that flag, so its 2,000-client figures come
from the per-second status stream. The load report is written by the client
process and is the source for the delivered snapshot rate.

## Results

### Game protocol at 8,000 players on one PC (2026-12-16)

State wire 10, 80 m / 24 entities, 10 inputs/s per client, 120 s steady, one
Windows PC (32 logical cores) for the server and all bots over loopback.

| Run | Snapshot threads | In sync | Median / p05 | Errors | Pass p95 | Server CPU | Out |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Bots only | 16 | 8,000 / 8,000 | 19.55 / 19.51 Hz | 0 | 18 ms | 4.2 cores | 275 Mbit/s |
| Bots only | 8 | 8,000 / 8,000 | 19.88 / 19.78 Hz | 0 | 23 ms | 2.9 cores | 284 Mbit/s |
| Bots, two real LARP clients and Lua/JS scripts | 16 | 8,000 / 8,000 | 17.63 / 17.33 Hz | 0 | 27 ms | 4.3 cores | 104 Mbit/s |

Both game clients passed their shared-population test and never lost the server.
In the third run all 8,000 bots joined at once while two games used the same
processor: the packet loop stood still once for 4.5 s during that join and
dropped 859,140 inputs (the bots send them again ten times a second). Nobody was
disconnected.

Before the same day's changes the first two runs gave 17.4 and 14.6 Hz (p05), and
the third left 47 bots out and reached 13.6 Hz. What changed: server scripts no
longer hold up joins and ticks, the snapshot threads share the work in small
portions, and packets are sealed with the plain Poly1305 (see "Build flags" in
the README).

Reports: `benchmarks/game-8k-16t-*.json`, `benchmarks/game-8k-8t-*.json`,
`benchmarks/game-8k-two-games-load.json`.

What this does not show: a public network, 8,000 real players (each sends an
outfit that goes to everyone, bots do not), protocol 9 clients (they cost
several times more) or the wider view of the public servers (350 m / 64).

### Game protocol after the 2,048 cap (2026-12-16)

`--sessions` now goes up to 8,192 in game mode. These runs show where the server
itself was in the way, and what is left. They are **not** a capacity figure: the
server and all bots shared one 2-core Linux machine over loopback.

| Run | Before | Now |
| --- | ---: | ---: |
| 8,000 clients, 350 m / 64: in sync | 7,101, the rest never | 8,000 after 3 to 8 s |
| 8,000 clients, 80 m / 24, 10 Hz asked: median rate | refused | 6.0 Hz |
| 2,000 clients, 250 m / 48: median rate | 15.3 Hz | 19.9 Hz |
| 2,000 clients, Linux default socket buffer: inputs lost | 28% to 30% | 0.4% |
| 2,000 clients, 350 m / 64, all protocol 10 | | 18.8 Hz |
| 2,000 clients, 350 m / 64, half on protocol 9 | | 12.0 Hz for everyone |

What was in the way:

* **The receive path.** The packet loop received, and also built snapshots. All
  that arrived during a snapshot pass had to fit the kernel's socket buffer,
  208 KB on a default Linux. At 8,000 clients 73% of all packets were lost, at
  2,000 clients almost a third. A thread of its own now receives
  (`recv_dropped`, `recv_queue_peak` in the status line).
* **The join.** One join built the Welcome again for every player and vehicle that
  did not fit, copied every player for the scripts, and lower-cased every online
  name. The client's repeated confirms then asked for more Welcomes.
* **Protocol 9 clients** cost several times more than protocol 10 clients, and the
  snapshot pass is shared: a server full of old clients is slow for everyone.

### Current build: 8,192 with cookies, rekey and delta snapshots

```text
command: pnet-server serve --sessions 8192 --snap-threads 8 --seconds 23
         pnet-load --clients 8192 --threads 16 --seconds 20 --rate 10

clients created:       8,192 / 8,192
connected:             8,192
welcomed:              8,192
synced:                8,192
saw a peer:            8,192
snapshot rate:         17.442 Hz per client (p05 17.05, p50 17.5)
client snapshots:      2,857,735
client inputs:         1,600,803
handshakes:            8,192 (each answered one cookie challenge)
RTT average / p95:     69.5 / 145 ms
handshake p50 / p95:   327 / 379 ms
client errors:         0
server send/recv err:  0 / 0
server snapshots sent: 3,141,713 (2,900,794 delta, 92.3%)
server bytes out/in:   839 MB / 192.4 MB
snapshot pass max:     28 ms
event-loop lag max:    100 ms
server lifetime:       23 s (20 s load + 3 s idle tail)
```

This is a headline run with the version-3 header, stateless cookies,
per-session deltas and the client's snapshot ACK. The extra 37-byte envelope
and ACK traffic are included. Delta snapshots made up 92.3% of sends; the rest
are periodic keyframes, the first frame per session and a short idle tail.

The earlier 60 s-lifetime run reported 46.7% deltas. That report counted about
20 s after the 20 s load, when every remaining session received keyframes until
the 20 s idle timeout and no client was left to ACK. It was a measurement tail, not an ACK/base failure:
the run had 0 NACKs. A 100-client control with a 12 s server lifetime measured
95.3% deltas, and the 23 s run above measures 92.3%. Use a short server tail for
any future delta-share comparison.

The short profile runs below used the same build and 20 clients unless noted:

| Profile | Clients / seconds | Average Hz | p05 Hz | Gate |
| --- | ---: | ---: | ---: | --- |
| wan (2%, 20 ms) | 20 / 3 | 18.00 | 17.0 | pass |
| lossy (5%, 30 ms) | 20 / 4 | 17.14 | 15.0 | pass |
| mobile (5%, 50 ms) | 100 / 10 | 16.70 | 15.3 | pass |

The mobile 20-client, 3-second run measured p05 14.0 and failed; the longer
100-client sample passed. The client delta path keeps a 16-frame history and
applies a delta to the exact base it names, so a value that changes and changes
back is restored correctly. Profile gates are p05 at least 15 Hz and at least 99%
of requested clients synced. These are synthetic impairment runs, not human
clients and not a two-hour soak.

### 8,192 sessions — the earlier headline run (pre-delta build)

```text
command: pnet-server serve --sessions 8192 --snap-threads 8 --seconds 60
         pnet-load --clients 8192 --threads 16 --seconds 20 --rate 10

clients created:       8,192 / 8,192
connected:             8,192
welcomed:              8,192
synced:                8,192  (100%)
saw a peer:            8,192
snapshots received:    3,039,889
snapshot rate:         18.55 Hz per client
inputs sent:           1,600,955
server inputs:         1,600,955  (no loss on loopback)
handshakes:            8,192
RTT average / p95:     57.4 / 99 ms
client errors:         0
server send errors:    0
server receive errors: 0
protocol violations:   0
server snapshot pass:  max 34 ms
event-loop max lag:    115 ms
server bytes out:      2.09 GB (60 s lifetime, including idle tail)
server bytes in:       115.5 MB
```

The 20 s steady phase ran after all clients connected. The server kept sending
snapshots to now-dead sessions until their 20 s idle timeout, so the lifetime
byte count includes an idle tail. Per-client receive rate comes from the load
report, not from the server's lifetime counter. The 60 s lifetime average was
about 278 Mbit/s, not a steady peak.

### 8,192 sessions with simulated WAN loss and jitter

Measured 2026-12-11. The compact run used 8,192 clients, 16 load threads, 25 s
of load, 5% loss in both directions and 0-30 ms downstream jitter. The server
used 16 snapshot threads. Per-session flow control reduced the send rate to a
measured 18.51 Hz; clients received 16.66 Hz after path loss.

```text
clients created:       8,192 / 8,192
welcomed:              8,192
synced:                8,192  (100%)
saw a peer:            8,192
snapshot rate:         16.66 Hz per client
client inputs:         1,910,515
client snapshots:      3,412,445
client errors:         0
RTT average / p95:     56.8 / 77 ms
server inputs:         1,910,515
server snapshots:      3,666,100
server send / recv:    0 / 0 errors
protocol violations:   0
server flow loss:      3.94% average
server send rate:      18.51 Hz average
server cwnd:           4,358 bytes average
server flow RTT:       65.7 ms average
pacer/cwnd skips:      1,848,973
snapshot pass:         max 19 ms
loop lag:              max 58 ms
tick rate under load:  26.9-28.7 Hz
server CPU:            333-410% (3.3-4.1 cores)
```

The 8-thread repeat delivered 16.56 Hz, but its tick fell to about 20 Hz during
the load. The 16-thread profile is the supported WAN test profile here. The
same 16-thread server returned to 30 Hz after the load stopped. The prior
loopback headline run delivered 18.55 Hz with no path loss.

The raw impaired reports are
[`docs/benchmarks/wan-8192-load.json`](benchmarks/wan-8192-load.json) and
[`docs/benchmarks/wan-8192-server.json`](benchmarks/wan-8192-server.json).

### 8,192-client handshake time and join tokens

Measured 2026-12-12. Profile: compact protocol, 8,192 clients, 16 load threads,
20 s of load, 10 Hz inputs, 8 snapshot threads, 50 s server lifetime and
`127.0.0.1` loopback. Two runs used an open server; two used
`--join-public-key keys/join.pub` and one shared token with no name binding. All
four runs created, welcomed and synced 8,192 clients, with 0 client errors, 0
rejected joins and 0 server send or receive errors.

```bash
pnet-server serve --key keys/server.key --port 39531 --sessions 8192 \
  --snap-threads 8 --protocol compact --radius 80 --entities 24 \
  --seconds 50 --report out/server-open.json

pnet-load --server 127.0.0.1:39531 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact --seconds 20 --rate 10 \
  --report out/load-open.json
```

Add `--join-public-key keys/join.pub` to `serve` and `--join-token <token>` to
`pnet-load` for the token runs.

`pnet-load` times each client from its init send to the first Welcome the load
loop reads. This includes the next load-loop pass (a 20 ms sleep plus work), so
it is a join time, not a pure network round trip. Throughput is the median
per-client snapshot rate.

| Case | Run | Handshake p50 | p95 | max | Median rate | RTT avg / p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Open | 1 | 317 ms | 377 ms | 404 ms | 17.60 Hz | 69.2 / 59 / 127 ms |
| Open | 2 | 385 ms | 446 ms | 469 ms | 17.85 Hz | 70.5 / 60 / 128 ms |
| Token | 1 | 848 ms | 925 ms | 943 ms | 17.35 Hz | 57.0 / 51 / 108 ms |
| Token | 2 | 854 ms | 948 ms | 969 ms | 17.35 Hz | 71.7 / 57 / 133 ms |

Pair means: open handshake p50 351 ms, p95 412 ms, max 437 ms, median rate
17.73 Hz, RTT average 69.8 ms. Token handshake p50 851 ms, p95 937 ms, max
956 ms, median rate 17.35 Hz, RTT average 64.4 ms.

A separate local 200-client smoke run (4 threads, 6 s) took 32 ms p50 open and
62 ms p50 with a token; its raw report is not archived. The 8,192 percentiles
include starting the whole swarm before the load window and the wait at the
start barrier, so they show the join ramp, not one quiet client. The token runs above measured about 500 ms more at p50; run
order and host CPU state also affect the spread, and median rate was about
0.4 Hz lower. Those runs verified tokens inline on the packet thread.

A bounded verify queue now runs the Ed25519 checks on a worker pool. The queue
holds up to 8,192 in-flight checks; a full queue drops the init, and the client
retries after 250 ms. The packet thread keeps the per-IP charge and allocates a
slot only after a valid check returns. Three reruns of the same setup measured
308-341 ms p50 (p95 376-415 ms), 18.35-18.8 Hz median rate, and 0 rejected
joins. A same-session open run measured 311 ms p50 (p95 375 ms) at 18.7 Hz, so
token joins now match open joins.

A bad-token flood of 8,192 clients (tokens signed by another key) admitted 0
clients: 65,536 rejected inits and 0 queue-full drops. The 8,192-client swarm
cannot overflow the queue, because an 8,193rd address would be needed for a
drop; a retry from an address is ignored while that address has a check in
flight. On the same server, 200 valid clients then joined. To
exercise the bound, a 10,000-client run with one verify worker caused 9,816
queue-full drops, with 80,225 rejects, 0 handshakes and 0 sessions.

The four median rates are 17.35-17.85 Hz. The headline setup measured a
17.01-17.36 Hz mean in three runs; the old build (commit `fcd3e05`) measured a
17.04-17.23 Hz mean in two. RTT is 79-104 ms now, versus 57 ms in the old
report. The builds overlap, so the 18.55 Hz headline points to a faster machine
state, not a recent code regression.

The summary of all four runs, with each run and the pair means, is
[`load-8192-summary.json`](benchmarks/load-8192-summary.json).

### 2,000 clients over a real WAN with simulated loss and jitter — fails the 15 Hz bar

Measured 2026-12-11 from this Windows PC over the public Internet to the live
official shard at `192.34.102.143:49251`. This is a real WAN path, unlike the
loopback runs above. `pnet-load` also dropped 5% of datagrams in both directions
and added 0-30 ms of downstream jitter. The load process used 32 threads and
2,000 clients for 150 s.

The shard kept its live configuration: game protocol, 2,048 sessions, 48
entities, 48 vehicles, 30 Hz tick, 20 Hz snapshot target, 4 snapshot threads and
a 250 m radius. The only service change was removing `--quiet` for the test so
the per-second status stream could be captured. `--quiet` was restored and the
service restarted immediately after the run. No gameplay setting changed.

An earlier 30 s attempt with 16 load threads ended at 960 welcomed clients; it
was still inside the join ramp. The 150 s run below is the recorded result.

```text
command: pnet-load --server 192.34.102.143:49251
         --public-key <official-server.pub> --clients 2000 --threads 32
         --seconds 150 --protocol game --rate 10 --loss-pct 5 --jitter-ms 30
         --report out/wan-2000-load.json

clients created:       2,000 / 2,000
connected:             2,000
welcomed:              2,000
synced:                1,909  (95.45%)
saw a peer:            2,000
all welcomed at:       65.0 s
client snapshots:      718,334
client inputs sent:    2,253,729
client errors:         0
client RTT avg / p95:  153.2 / 227 ms
client snapshot rate:  2.39 Hz wall-clock over 150 s
                       2.83 Hz after all clients were welcomed
server sessions peak:  2,000
server handshakes:     2,000
server join rejected:  0
server snapshots:      817,651 through 169.1 s
server delivered rate: 3.31 Hz per client (86.4-169.1 s, 2,000 sessions)
server target rate:    16.66 Hz average
server flow loss:      8.38% average
server flow RTT:       282.3 ms average
server cwnd:           2,986 bytes average
server egress:         137.2 Mbit/s lifetime average
server ingress:        22.1 Mbit/s lifetime average
server CPU:            64.2% average over 101 samples
                       96.6% average, 81-101% range while 2k present
                       peak 103% (pidstat)
server snapshot pass:  max 133 ms
server event-loop lag: max 195 ms
```

The client snapshot rate is the reported delivered rate. The server's
`flow_rate_hz_avg` is a per-session target, not a delivery counter. The 3.31 Hz
figure is derived from the server's `snapshots` counter over the window when all
2,000 sessions were present. The server sent 817,651 snapshots through 169.1 s;
clients received 718,334, or 87.8%.

The run failed the harness thresholds: all clients were welcomed, but 95.45%
synced is below 99%, and the harness's 2.39 Hz wall-clock snapshot average is
far below 15 Hz. The post-warm-up delivered rate is 2.83 Hz. The 4-thread live
profile reached a 133 ms snapshot pass and 195 ms event-loop lag while using
about one CPU core. The target rate stayed at 16.66 Hz, but the shard did not
deliver it.
This is a capacity result for the current live game profile, not a passing
capacity claim. It does not contradict the 2,000-client loopback row in the
scaling table: that run used 24 entities and an earlier build on loopback.

Raw reports:
[`docs/benchmarks/wan-2000-load.json`](benchmarks/wan-2000-load.json),
[`docs/benchmarks/wan-2000-server-summary.json`](benchmarks/wan-2000-server-summary.json),
the per-second
[`docs/benchmarks/wan-2000-server-status.jsonl`](benchmarks/wan-2000-server-status.jsonl),
the client
[`client live timeline`](benchmarks/wan-2000-client-live.jsonl) and the
[`pidstat CPU samples`](benchmarks/wan-2000-pidstat.txt).
The server summary is derived from journald status lines because the live
service has no final server report.

### How the per-session control works

Each session records the sequence, bytes and send time of every datagram. The
client's ACK bitmap resolves delivered and lost packets. The server keeps an
EWMA loss estimate and an RTT estimate, then sets:

* a target snapshot rate of `base × (1 - 2 × loss)`, with a floor of 25% of the
  20 Hz base;
* a token bucket with two snapshots of capacity, so a lossy session skips
  occasional snapshots without a large burst;
* a congestion window between 2 and 256 packets, reduced on loss and increased
  on clean feedback.

A lossy client slows only its own session. The compact 8k run still built one
20 Hz frame for all sessions; the pacer skipped sends inside that pass. This is
per-session rate pacing, not a global burst shaper: the pass still sends all due
sessions in parallel. The 8k WAN test is compact. A multi-fragment protocol-8
snapshot uses one pacing token and sends its fragments back-to-back.

### Scaling curve

| Clients | Snapshot rate | RTT avg / p95 | Egress average |
| ---: | ---: | ---: | ---: |
| 64 | 19.2 Hz | 20.8 / 21 ms | — |
| 2,000 | 19.1 Hz | 22.4 / 23 ms | 97.8 Mbit/s |
| 2,000 game, real WAN + 5% loss | 2.39 Hz harness (2.83 steady) | 153.2 / 227 ms | 137.2 Mbit/s |
| 8,000 | 18.7 Hz | 37.2 / 74 ms | 386.6 Mbit/s |
| **8,192** | **17.44 Hz** | **69.5 / 145 ms** | **839 MB, 23 s, 92.3% deltas** |
| 8,192 (earlier) | 18.55 Hz | 57.4 / 99 ms | 2.09 GB, 60 s lifetime |
| 200 (game mode) | 19.1 Hz | 20.8 / 21 ms | — |

The 64, loopback 2,000 and 8,000 rows are earlier builds of the same code; their egress is
the server's cumulative counter at the end of the load. The 17.44 Hz row is the
current compact build; the 18.55 Hz row is the earlier pre-delta run. The
game-mode row is a smaller game run. The RTT is the
client's ping interval plus the server's queueing delay. The load process polls
each socket every 20 ms, so 20 ms is the floor; the rise at 8,192 is CPU and
queueing on one PC.

The real-WAN game row is not a like-for-like comparison with the loopback rows.
It used 48 entities, 4 snapshot threads and a real Internet path, and it failed
the 15 Hz bar. It records the current live shard's limit for that profile.

### Protocol-8 mixed 8k profile — supported limit

The 8,000-client mixed test with two real LARP clients is supported at **9
entities per snapshot and 16 snapshot threads** on one host. This is a
single-host test profile, not a protocol limit.

Measured 2026-12-11. The 9/16, 10/16 and 24/8 reports are in
`docs/benchmarks/`. The 8/16 baseline is a local observation; its report is not
archived.

| Profile | Entities | Snapshot threads | Synced | Snapshot rate | Peak egress | Meets mixed requirement? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 8k mixed, 9/16 | 9 | 16 | 8,000 / 8,000 | 15.43 Hz | 860 Mbit/s | yes; both clients in world |
| 8k mixed, 10/16 | 10 | 16 | 8,000 / 8,000 | 9.01 Hz | 638 Mbit/s | no; below 15 Hz |
| 8k mixed, 8/16, prior | 8 | 16 | 8,000 / 8,000 | 16.14 Hz | 910 Mbit/s | yes; both clients in world |
| 8k mixed, 24/8 | 24 | 8 | 3,082 / 8,000 | 6.71 Hz | 1,143 Mbit/s | no; clients lost each other |
| 8k bots only, 24/8 | 24 | 8 | 8,000 / 8,000 | 10.96 Hz | 2,069 Mbit/s | no; no real clients |
| 8k focused, 24/8 | 24 | 8 | 8,000 / 8,000 | 7.77 Hz | 1,331 Mbit/s | no; Alpha only; 100 rejected inputs |

The 9/16 run kept both real clients in world, with 0 errors and 0 violations,
a 68 ms maximum snapshot pass and 571 ms maximum loop lag. The 10/16 run kept
both clients in world and synced all 8,000 bots, but fell to 9.01 Hz, 119 ms
snapshot pass and 713 ms loop lag; its RTT average rose to 830 ms. The 9/16 and
10/16 runs used a 120 s load; the 8/16 run used 180 s.

#### Passing 8/16 baseline

The 8-entity / 16-thread run is the earlier passing baseline. It used a 180 s
load and predates the later input-reporting change. It synced 8,000/8,000 at
16.14 Hz with both real clients in world. It had 0 send and receive errors, one
rejected input, a 68 ms maximum snapshot pass and 635 ms maximum loop lag. Peak
egress was 910 Mbit/s. The report is in `praetor-net/out/pass8e16t/`. It is a
lower cap than 9/16, so it is the baseline, not the highest passing profile.

The 9/16 run peaked at 860 Mbit/s. The 10/16 run delivered 638 Mbit/s at 9.01
Hz; to hold 15 Hz it would need about 1.0 Gbit/s. **The estimated 1 Gbit/s demand
line starts at 10 entities.** The first actual mixed run above 1 Gbit/s is 24/8 at
1,143 Mbit/s, but its snapshot rate is only 6.71 Hz. The 24/8 bot-only run is
not a mixed result.

#### 24-entity bandwidth limit

The 24/8 mixed run delivered 1,143 Mbit/s at 6.71 Hz. The 24/8 bots-only run
delivered 2,069 Mbit/s at 10.96 Hz. A 24-entity snapshot at 15 Hz would need
roughly 2.5-2.8 Gbit/s: the mixed rate extrapolates to about 2.56 and the
bots-only rate to about 2.83. That is an estimate from the snapshot size, not a
measured 15 Hz run. The one-host 1 Gbit/s loopback cannot carry it. This is why
the 24/8 profile is not a supported 15 Hz mixed profile.

The reason is the snapshot cost. A protocol-8 snapshot carries names, ids and
the world block; it is much larger than the compact 11-byte player record. At
8,000 sessions and 24 entities, 8 snapshot threads cannot keep the pass short
enough while two game clients, the load process and the server share one PC.
The 9-entity profile is the highest cap that still holds 15 Hz on this host. It
is a test-profile cap, not a wire limit; a larger host or more snapshot threads
can use more entities at a lower session count.

Supported 9/16 commands:

```bash
pnet-server serve --bind 127.0.0.1 --port 39500 --protocol game \
  --sessions 8192 --tick-hz 30 --snapshot-hz 20 --snap-threads 16 \
  --radius 80 --entities 9 --seconds 250 --report out/mixed-server.json

pnet-load --server 127.0.0.1:39500 --protocol game --clients 8000 \
  --threads 16 --seconds 120 --rate 10 --report out/mixed-load.json
```

#### Per-second mixed telemetry

The server prints a status object every second. `cpu_pct` is the server process
CPU (Windows; it can exceed 100 on a multi-core host), `snapshot_lag_ms` is the
last snapshot schedule lag, `snapshot_pass_ms` is the last build/send pass,
`tick` and `tick_hz_actual` are the world tick count and measured rate, and
`loop_lag_max_ms` is the cumulative maximum.

Redirect the server output and run the client sampler with the two game PIDs:

```powershell
pnet-server serve ... > out/mixed-server.log
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/mixed-client-fps.ps1 `
  -AlphaPid <pid> -BetaPid <pid> -Seconds 300 -OutFile out/client-fps.csv
```

The sampler writes one row per client per second: elapsed seconds, client,
FPS, milliseconds per frame, draw calls and the full window title. It appends
each second, so an interrupted run keeps the samples already taken. Run it while
the load and both clients are active. The server status lines and the CSV share
the run clock.

### Before the sender split

At 8,000 sessions on one send thread, the same test welcomed and synced all
8,000 clients, but snapshots fell to 6.6 Hz and RTT rose to 80 ms. That result
is kept here on purpose: the fix was architectural, not a lower assertion.

## Bandwidth arithmetic

Compact snapshot at 24 players:

```text
payload     26 + 24 × 11                 = 290 B
record      290 + 37                     = 327 B
UDP/IPv4    327 + 28                     = 355 B
per second  8,192 × 20 × 355             ≈ 58.2 MB/s = 465 Mbit/s
```

The measured average was below the 465 Mbit/s theoretical figure because the
average visible count was below 24 and many frames were deltas. The server's
`mbps_out` is a cumulative running average, not an instantaneous peak. The
current 23 s run averaged about 292 Mbit/s, including its 3 s idle tail.

Input at 10 Hz:

```text
payload     29 B
record      29 + 37                      = 66 B
UDP/IPv4    66 + 28                      = 94 B
per second  8,192 × 10 × 94              ≈ 7.7 MB/s = 61.6 Mbit/s
```

Total steady traffic is therefore about 527 Mbit/s of UDP payload plus headers.
A 1 Gbit link can carry this profile only with little headroom; a 10 Gbit link
or multiple shards leaves room for bursts and retransmits.

## What limits this run

* In the 8k runs, one packet thread per shard must decrypt about 82k inputs/s
  and run the world; at 8,192 it is the next bottleneck.
* At 2,000 game clients the live 4-thread shard delivered 3.31 Hz per client.
  The measured snapshot pass reached 133 ms and the event-loop lag reached 195
  ms, while the process used about one CPU core. The packet/snapshot loop is
  the limit, not the 20 Hz target alone.
* The 2,000-client join storm took 65 s with 32 load threads and 5% loss. The
  server rejected 0 joins; the ramp is a client-thread and path-loss limit, not
  admission control.
* In the 8k runs, the client swarm is one process on the same PC and competes
  for the same cores. 16 threads poll 512 sockets each.
* The 8k path is Windows loopback with no packet loss. The 2k path is a real
  WAN, but both add client-side loss and jitter in `pnet-load`; neither uses
  tc/netem, a congested uplink or NAT emulation.
* ML-KEM handshakes are CPU-heavy. The 8k run completes 8,192 inits in the
  connect phase; the 2k real-WAN run took 65 s. An Internet join storm needs
  admission control.

## Honest caveats

* The 8,192 runs are loopback with client-side simulated loss and jitter. The
  2,000 run uses a real WAN, but its loss and jitter are still injected inside
  `pnet-load`; neither run uses tc/netem, a congested access link or a mobile
  path. Real path loss is in addition to the injected 5%.
* The 8k tick rate is below 30 Hz during the loaded phase, even with 16 snapshot
  threads. The packet thread and one host remain the limit.
* Synthetic bots, not human players and not a real game client.
* The 8k steady phase is 20 s. The 2k run has an 83 s window with all 2,000
  sessions. Neither is a multi-hour soak.
* The 8k runs use one machine. The 2k run uses a local PC and a VPS, but one
  synthetic load process still drives every client.
* The 2k server counters come from a temporary per-second status stream; the
  live service has no final server report, and its `cpu_pct` status field read
  0.0. The CPU figures above come from `pidstat`; the samples are linked above.
* The server binary is a network test bed, not a full game server. It implements
  the transport and the sync loop; game rules, accounts and anti-cheat remain
  in the host application.

## How to reproduce

```bash
cd praetor-net
./scripts/scale-test.sh
```

The script builds, generates a key if needed, starts one shard, runs the swarm,
and leaves `out/server.json` and `out/load.json`.

The WAN-loss test is:

```powershell
pnet-server serve --port 39515 --sessions 8192 --snap-threads 16 --seconds 40 `
  --report out/loss8k-server.json > out/loss8k-server.log
pnet-load --server 127.0.0.1:39515 --clients 8192 --threads 16 --seconds 25 `
  --rate 10 --loss-pct 5 --jitter-ms 30 --report out/loss8k-load.json
```

Check `flow_loss_pct_avg`, `flow_rate_hz_avg`, `flow_paced`, `tick_hz_actual`
and `snapshot_pass_max_ms` in the server report. The load report is the source
for delivered snapshot rate and client errors.

The real-WAN 2,000 test is:

```bash
pnet-load --server <official-host>:49251 --public-key <official-server.pub> \
  --clients 2000 --threads 32 --seconds 150 --protocol game --rate 10 \
  --loss-pct 5 --jitter-ms 30 --report out/wan-2000-load.json
```

The live unit must not use `--quiet` while this runs. Restore it afterwards.
Use the deployed `server.pub`; do not substitute a locally generated key.
