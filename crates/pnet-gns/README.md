# pnet-gns

PRAETOR NET/1 as a drop-in **GameNetworkingSockets**. Built as
`libGameNetworkingSockets.so` / `GameNetworkingSockets.dll`, it replaces
Valve's library in hosts built against GNS 1.4-era headers
(`SteamNetworkingSockets012`, `SteamNetworkingUtils004`, flat API v009/v003)
and carries every connection over pnet: X-Wing (ML-KEM-768 + X25519) with the
server key pinned by the client, AEAD records with a replay window, and the
GNS semantics hosts depend on (connection states and callbacks, reliable
ordered and unreliable messages, lanes, pacing, send-buffer limits, poll
groups, real-time status, keepalives).

It was built and measured against Open77 (a Cyberpunk 2077 multiplayer
platform): the Linux dedicated server, its bots and the Windows game client,
unmodified, with only the library swapped. See
[the benchmark](../../docs/benchmarks/open77-vps-2026-12-12.md).

## Build

```bash
cargo build --release -p pnet-gns                      # target/release/libGameNetworkingSockets.so
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release -p pnet-gns   # AVX2 build for servers
cargo build --release -p pnet-gns --target x86_64-pc-windows-gnu      # GameNetworkingSockets.dll
```

`pnet-gns-tool selftest 16 5` connects 16 clients through the library and
echoes reliable and unreliable traffic; `pnet-gns-tool overload 16 2000`
stops reading for two seconds and checks the overload rules below.
`pnet-gns-bench LIB` times the hot API calls of any GNS library.

## Keys and logs

* Server: `PNET_GNS_SERVER_KEY`, else `pnet-keys/server.key` next to the
  library (created on first use). Client: pins `PNET_GNS_SERVER_PUB`, else
  `pnet-keys/server.pub` next to the library.
* One log per process in `PNET_GNS_LOG_DIR` (else `pnet-gns-logs` next to the
  library); `PNET_GNS_LOG_LEVEL`, `PNET_GNS_STDERR=1`.
* Once a second a JSON line goes to `pnet-gns-stats-<stamp>-<pid>.jsonl`
  (`PNET_GNS_STATS_MS`, `PNET_GNS_STATS_FILE`): connections and pings, wire
  counters, receive and send queues (waiting, oldest, dropped), and the time
  spent in each hot API call. When the host stops taking messages the log
  says so, and says when it takes them again.

## Overload rules (0.3)

A GNS host that falls behind must not build a backlog that turns into
multi-second round trips. pnet-gns 0.3 bounds both directions:

| Setting | Default | What it does |
| --- | --- | --- |
| `PNET_GNS_RECV_MAX_AGE_MS` | 250 | unreliable messages older than this when the host takes them are dropped |
| `PNET_GNS_RECV_MAX_UNRELIABLE` | 128 | unreliable messages that may wait per connection; stale ones at the head are shed as new ones arrive, and past the cap new ones are dropped until the host catches up |
| `PNET_GNS_RECV_MAX_RELIABLE_BYTES` | 1 MiB | reliable bytes that may wait per connection; past that new segments are not acknowledged, so the peer's flow control holds them |
| `PNET_GNS_SEND_MAX_AGE_MS` | 500 | unreliable sends older than this are expired instead of sent |

Reliable messages are never dropped and stay in order. Receive queues keep
reliable and unreliable messages apart, so a reliable message at the head
never blocks stale unreliable ones from being shed.

Other knobs: `PNET_GNS_SEND_THREADS`, `PNET_GNS_HS_WORKERS`,
`PNET_GNS_DEFAULT_SEND_RATE`, `PNET_GNS_MMSG` (Linux `sendmmsg`/`recvmmsg`,
on by default).

## Changes

* **0.3.0** - bounded receive queues with stale shedding and reliable flow
  control, send-side expiry, per-second telemetry with host-stall warnings,
  hot-path work moved out of the lock (records planned under it, sealed
  outside, sent with `sendmmsg`), O(1) lane accounting, an AVX2 build.
* **0.2.1** - first release measured with Open77.
