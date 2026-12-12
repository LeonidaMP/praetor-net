# Architecture

## One shard

```text
                       ┌──────────── handshake workers (8) ────────────┐
                       │  ML-KEM decap + X25519 + HKDF + confirm HMAC  │
                       └───────────────────────┬───────────────────────┘
                                               │ accept / keys
clients ──UDP──▶ packet thread ────────────────┼──▶ session slot table (8,192)
                  recv, decrypt                 │        │
                  replay check                  │        │ tick 30 Hz
                  input validation              │        ▼
                  reliable ACK                  │   authoritative world
                  pong                          │   spatial grid 50 m
                                               │        │ frame at 20 Hz
                                               ▼        ▼
                       ┌──────── 8 snapshot senders (scoped threads) ────────┐
                       │ build payload → seal → send for its slot chunk     │
                       └────────────────────────────────────────────────────┘
```

No mutex is on the 20 Hz send path. The packet thread owns the session's
receive half and the world; each sender thread owns a disjoint `chunks_mut`
slice of the session table for the duration of one snapshot pass.

## Why the split exists

A single thread that receives 10 Hz inputs from 8,192 clients (about 82k
packets/s) and also builds, encrypts and sends 20 Hz snapshots (about 164k
packets/s) cannot keep the 20 Hz deadline on Windows. The first version of this
server measured 6.6 Hz snapshots per client at 8,000 sessions. Moving the send
work to eight scoped threads raised the same run to 18.7 Hz.

The packet thread keeps a bounded receive batch (4,096 datagrams per pass), so
the 20 Hz timer is never starved by an endless drain. Inputs that arrive during
a snapshot pass wait in the kernel receive buffer (16 MB).

## Session table

* 8,192 fixed slots. `--sessions` can only lower the count.
* `conn_id = random_high_bits | slot`. A packet's slot is `conn_id & 0x1fff`;
  the high bits are a per-run salt, so a forged id that misses the salt is
  dropped before any table access.
* A packet is accepted only if the authenticated header's `conn_id` matches the
  slot. The authenticated source address must match the session, unless the
  packet is the first one from a new path; that path must echo a challenge
  before the session switches.
* Sessions are evicted after 20 s without a valid packet.

## Handshake

1. Client sends its init with an empty cookie: KEM ciphertext, X25519 ephemeral
   key, client nonce, name and an optional signed join token.
2. The packet thread answers a missing or stale cookie with a 32-byte stateless
   challenge, `HMAC(cookie_secret, address || port || time_slot)`. No slot, queue
   entry or pending map entry exists yet. The client appends the cookie to the
   same init and retries. A cookie-bearing init from a spoofed source cannot pass
   this check, so it fills no pending slot.
3. The packet thread charges the attempt to the per-IP budget, then, if the
   shard has a join public key, queues the init for Ed25519 verification on a
   worker pool. The queue holds up to 8,192 in-flight checks; a full queue
   drops the init and the client retries after 250 ms. A retried init is ignored
   while its check is in flight. A bad token gets an 8-byte reject and no KEM
   work. A valid result returns to the packet thread, which allocates a slot
   and queues the ML-KEM job.
4. A worker runs ML-KEM decapsulation, generates the server ephemeral key,
   derives 96 bytes with HKDF-SHA256, and returns a 92-byte accept plus the
   confirm key. The accept carries the assigned connection id.
5. The client verifies the server confirmation, sends a 40-byte confirm, and
   immediately sends its first reliable message (a Welcome request in
   protocol-8 mode) or waits for the compact Welcome.
6. The server creates the session only after the client confirmation verifies.

The packet thread never does a KEM or signature operation. The pending map is
capped at the free slot count, and a per-IP token bucket limits init attempts. Join tokens are
bearer credentials: they prove that the issuer signed the token, not that the
holder is its named subject. Use short lifetimes on a public shard.

## Game loop

* **Tick: 30 Hz.** Increments the world clock and ages inputs.
* **Snapshot: 20 Hz.** Rebuilds the spatial grid, copies a read-only `Frame`,
  then the configured sender threads build and send. Each session can skip a
  pass under its own loss and pacing budget.
* **Input: 10 Hz in the load test, up to 20 Hz per client in a game.** Sequence
  numbers must increase. Non-finite, out-of-range and over-speed transforms are
  rejected and counted in the report's `violations` field. The report also
  splits them by reason. A seated player may take the server-owned vehicle's
  position within the vehicle entry distance; that transition is not a violation.
* **Interest: configurable.** The compact test uses 80 m and 24 players for the
  8,192 run; a game profile can use 100–350 m and 16–64 players at a lower
  session count per shard.   The supported single-host 8k protocol-8 mixed test
  uses 9 entities and 16 snapshot threads; it synced 8,000/8,000 at 15.43 Hz.
  The 10-entity run fell to 9.01 Hz and 638 Mbit/s; 24 entities with 8 threads
  synced only 3,082/8,000 at 6.71 Hz and 1,143 Mbit/s. The estimated 1 Gbit/s
  demand line starts at 10 entities; the first actual mixed run above 1 Gbit/s is 24/8. The
  cap is a test-profile limit, not a wire limit.
* **Axes:** the internal world is x/z ground and y height. The game protocol is
  x/y ground and z height; `proto8` converts at the boundary in both directions.
* **Compact snapshot:** 26 bytes of header plus 11 bytes per player.
* **Game snapshot:** the bincode `ServerMessage::Snapshot`, including
  names, ids and the world block, split into unreliable fragments above 1,163
  bytes.
* **Delta snapshot:** a client that sets the capability bit receives a delta
  against its last applied tick, with an absolute own position and a dirty
  field mask per entity. A missed baseline makes the client send a NACK and the
  next frame is a full keyframe. A keyframe is sent every 40 frames anyway.
* **Optional compression:** the server may wrap a full or delta frame in a
  small RLE stream, and only when the packed frame is smaller. The client opts
  in with an input flag; a client that never sets it receives raw frames.

## Reliable channel

Welcome is reliable. The frame carries a message id, the sender's cumulative
ack and the application kind. Retransmission is 250 ms; after 24 attempts a
frame is retried once a second, and one unacknowledged for 15 s closes the
session (dropping it would stall the in-order receiver for good). The
receiver delivers in order, drops duplicates and answers with a cumulative
ack, plus a selective ack (`KIND_REL_SACK`) when it holds frames beyond a gap.
At most 256 frames are in flight; waiting messages are queued by class
(essential, gameplay, cosmetic) with caps and deadlines and get their id only
when they enter the window, so a dropped waiting message never leaves a hole.
This is deliberately small: snapshots stay unreliable and are never retransmitted.

## Per-session congestion control and pacing

Every server packet gets a sequence number. The peer's header carries a 32-packet
ACK bitmap. A session feeds that bitmap into a flow controller that:

* resolves delivered and lost packets, including packets older than the bitmap;
* keeps an EWMA loss estimate and an RTT estimate;
* reduces its target snapshot rate as loss rises, with a floor of 25% of the
  20 Hz base;
* holds a two-snapshot token bucket and a 2-256 packet congestion window.

A snapshot that the token bucket or window rejects is a pace skip, not a send
error. One lossy client does not change another session's rate. The token bucket
paces each session; it is not a global burst shaper. A multi-fragment protocol-8
snapshot still uses one token and sends its fragments back-to-back. The
controller lives in `flow.rs`; `Session` owns one instance.

`pnet-load` can inject loss in both directions and downstream jitter. This
let the 8,192-client test run at 5% loss and 30 ms jitter with all clients
synced and zero client errors.

## Rekey

The record header carries a 32-bit key epoch. The next key is
`HMAC-SHA256(current, label || next_epoch)`, so both sides derive the same
chain without a handshake. A sender rotates before 2^24 records by default
(`rekey_records` in `ServerConfig`), resets its sequence and keeps the epoch in
every header. A receiver derives forward on demand, keeps four old epochs for
reordered records and rejects an epoch more than 64 ahead. A lost record cannot
desynchronise the schedule. The chain is one-way, so a later key does not reveal
an earlier one.

## Path validation and migration

A session keeps its validated source address. When a valid record arrives from
a new address, the server sends an encrypted path challenge with a random
nonce to that address and does not process the record. The peer echoes the
nonce on the new path; only then does `session.addr` change. The old address
stays authoritative during the exchange, so an off-path attacker cannot steal
the session. A record from the old path after the switch starts a fresh
challenge. The client can call `Client::rebind()` to move its local socket
without a new handshake.

## Shard handoff and rendezvous

`pnet_core::handoff` defines a signed export ticket and a two-sided state
machine. The source keeps authority while the ticket is prepared. The target
verifies the source signature, its own shard id, the lifetime and the entity
fields, then stages the entity. Only `commit` moves authority; `abort` leaves
the source authoritative and a duplicate import fails.

`pnet_core::handoff_transport` carries the state machine over a short TCP
control connection. The source must already hold the entity; `prepare_export`
rejects an entity the source does not own. The source sends `Import`, the target
stages it, the source sends `Commit`, and the source releases only after the
commit reply. If that reply is lost, the source queries `Status` and releases
only if the target reports the entity. Staged imports expire with the ticket,
so a source crash does not block the player id forever. A `Status` request
reports held, pending, committed and exporting state. `Hold` and `Export` are
accepted only from a loopback peer, so a remote host cannot claim or export an
arbitrary entity. `pnet-server` starts the listener with `--handoff-port`,
`--handoff-shard`, `--handoff-key` and one or more `--handoff-trust
SHARD_ID=PATH` entries. A `CommitHook` runs on the target before the commit
reply; the server can append the committed entity to `--handoff-report`. The
two-process test starts two `pnet-server` processes and moves one entity across
the border. It also checks that an untrusted source is rejected.

`pnet_core::rendezvous` is an in-memory registry keyed by region. A shard
registers and heartbeats its address, player count and capacity. A lookup
returns a healthy shard with enough free slots and the lowest load ratio. The
`pnet-server rendezvous` subcommand serves `/v1/register`, `/v1/heartbeat`,
`/v1/lookup` and `/v1/health` on a loopback TCP port.

## Metrics and tracing

The packet loop publishes its counters to `pnet_core::metrics::Metrics` once
per second. `pnet-server --metrics` serves the Prometheus text at `/metrics` on
a loopback port and requires the admin bearer token. It refuses a non-loopback
bind. The per-second JSON status line remains for logs. Handshake, token
verification and snapshot passes emit `tracing` spans in `pnet-core`; the
server binary installs the subscriber, so `RUST_LOG=debug` shows one handshake
end to end.

## Scale-out

* One process = one shard = up to 8,192 sessions.
* Run one shard per UDP port (or one process per core/area) and point clients
  at the nearest one.
* On Linux, `SO_REUSEPORT` can spread several sockets over one port, but the
  session table then has to be partitioned by a consistent hash; this build does
  not implement that.
* The world is per shard. For a seamless city, run shards as cells of one
  region: the rendezvous plans a dynamic cell map (split, merge, rebalance,
  failover), each shard hands players off at the border in two phases, ghosts
  its border players to its neighbours, and applies cross-border events
  exactly once. Viewers get prioritized snapshots (interest management, LOD
  tiers, bounded staleness, protected baselines). See [SCALE.md](SCALE.md).

## Boundaries

* One-use join tokens and an issuer service. Tokens are bearer credentials.
* Game-world placement of a handed-off entity in a game backend. Shard mode
  places it in the built-in compact world (the client claims it on the new
  shard); a protocol-8 game backend still has to adopt transfers.
* Full NAT traversal. Path validation covers rebinding, not hole punching
  through a symmetric NAT.
* An independent audit. The construction is documented and tested, not audited.

See [RELEASE.md](RELEASE.md) for the evidence behind each implemented feature
and the two external gates.
