# Scale-out: interest, prioritization, cells and handoff

One shard carries up to 8,192 sessions, but a city full of players is not
limited by the session table. It is limited by three things: how much state
each node simulates, how much it fans out to every viewer, and what the
transport does when a node falls behind. This document describes the layers
that bound all three, how they handle the hard cases, the wire additions, how
to run them, and what was measured.

```text
                  rendezvous (registry + cell planner)
                     ▲ heartbeats with per-cell population
                     │ map epochs, shard directory
   ┌─────────────────┼──────────────────┐
   │  shard 1        │        shard 2   │      clients
   │  cells A, B ◄───┼── mesh ──► C, D  │  ◄── prioritized snapshots
   │  interest +     │   TCP: handoff,  │      Transfer → Claim
   │  prioritization │   edge events    │
   │  per viewer     │   UDP: ghosts    │
   └─────────────────┴──────────────────┘
```

## The layers

### 1. Transport queue policy (per session)

Snapshots are unreliable, paced per session by the flow controller and never
queued: a late snapshot is replaced, not retransmitted. The reliable channel
now has explicit queue policy (`session::RelPolicy`):

| Class | Used for | Waiting limit | Under overload |
| --- | --- | --- | --- |
| Essential | Welcome, Hello, Transfer, Claim | 4,096 messages | never dropped; overflow closes the session |
| Gameplay | events, chat | 2,048 messages, 3 s | oldest waiting dropped |
| Cosmetic | nice-to-have | 256 messages, 0.5 s | oldest waiting dropped, admitted after gameplay (4:1) |

* At most 256 frames are in flight per session (below the receiver's 1,024
  window). A message gets its id only when it enters the window, so a dropped
  waiting message never leaves a hole: the receiver's in-order delivery never
  stalls on it.
* Selective acks (`KIND_REL_SACK`) report frames held beyond a gap, so one
  lost frame no longer makes the sender resend everything after it every
  250 ms.
* A frame that reaches the attempt limit stays in flight on a slower timer
  (dropping it would stall the receiver for good); one unacknowledged for
  15 s closes the session instead of stalling it.
* A prioritized viewer that has sent nothing for 2 s is paused (no frames
  until it talks again), and a session whose player moved to another shard
  stops getting frames once its client has gone quiet for 1 s. Without acks
  every frame would be a keyframe.

The same policy idea is in `pnet-gns` 0.3 for the GameNetworkingSockets
drop-in: stale unreliable messages are dropped after 250 ms, at most 128 wait
per connection, and reliable data is held back by flow control instead of
queued without end.

### 2. Interest management and prioritization (per viewer)

`interest::ViewerState` makes two separate decisions every frame:

**Membership** (who the viewer sees):

* candidates enter within `radius_m` (default 150 m) and leave only beyond
  `radius_m + hysteresis_m` (20 m), so an edge walker does not flicker;
* at most `max_members` (64), nearest first, current members ranked 10 m
  closer than they are so a crowd does not churn the set;
* at most `enter_budget` (8) new members per frame, so a join wave is spread.

**Freshness** (whose state is sent this frame):

* every member has a priority accumulator that grows each frame by its tier
  weight: near (≤ 35 m) every frame, mid (≤ 90 m) every 3 frames, far every
  8 frames; a member faster than 12 m/s moves one tier closer and its weight
  grows with speed;
* the largest accumulators are sent within `update_budget` (24 per frame);
* bounded staleness: a member whose tier interval has elapsed is forced
  ahead of the accumulators, oldest first.

**Baselines are protected**: entities the acknowledged base frame does not
contain, and renames, are always sent; a keyframe (every 40 frames, after a
NACK, when the base is unknown, or when the forced set would not fit) lists
every member and is never cut by the budget. Deferring low-priority state
therefore never leaves a late-joining or recovering client without a
consistent picture.

### 3. Client reconstruction, extrapolation and smoothing

`view::RemoteView` rebuilds the viewer's world from prioritized frames:

* membership is the base frame plus the frame's renames, removals and
  updates, so it always equals the server's membership for that tick;
* a member without fresh state keeps the newest state the client has seen,
  in the base or any later frame, so a lost or reordered delta never moves an
  entity back in time;
* between updates an entity is extrapolated from its velocity for at most
  500 ms (position-only extrapolation for background actors);
* a correction is blended out over 120 ms instead of snapping, unless it is
  larger than 4 m (a teleport); a rename (shard handoff) keeps the entity's
  smoothing, so a player crossing a border is one continuous entity.

`ViewStats` measures what a player would notice: correction sizes, snaps, the
age of the state on screen, and the jump at a handoff.

The server measures velocity over at least 80 ms (`world::VEL_WINDOW_MS`),
clamped to the speed limit. Two inputs read in the same loop pass are
microseconds apart; a speed from that interval is thousands of m/s, and it
made every viewer's extrapolation jump (the first multi-shard run had 294,643
snaps; with the windowed velocity, 765 to 893 in the same test).

### 4. Cells: dynamic spatial partitioning

`cells::CellMap` is a quadtree of cells, each owned by one shard. The
rendezvous runs a `cells::Planner` per region from the populations the shards
report every second:

* **Split** a cell above `split_players` (400) into four children owned by
  the same shard (a split alone moves nobody) - unless the children would be
  smaller than `min_cell_m` (125 m), the cell is at the maximum depth, or the
  split would create more crossings per second than `max_handoffs_per_s`
  (40; estimated as `2·N·v / (π·side)` for the two new inner lines, plus the
  crossings the shard measured). Past those limits the cell is marked *hot*
  and stays on one shard, which degrades update rates through layer 2.
* **Rebalance** by moving one whole cell per planning pass from the busiest
  shard to the least loaded one (when the busiest has more than 1.3 times the
  mean and at least 40 players more), preferring a cell that borders the
  receiver.
* **Merge** four same-owner sibling cells with fewer than `merge_players`
  (120) together. Split and merge thresholds are far apart and every cell has
  a cooldown (10 s), so the map does not oscillate.
* **Failover**: a shard that stops heartbeating loses its cells to the least
  loaded live shard.

Shards look owners up in an `OwnerGrid` (a flat array at the finest depth).
`GET /v1/cells?region=R` returns the map, the shard directory and the recent
plan log; `GET /v1/locate?region=R&x=..&z=..` returns the shard that owns a
point.

### 5. Shard runtime: handoff, ghosts and edge events

`shard::ShardLink` runs on the packet thread; HTTP to the registry, TCP
handoffs and edge delivery run on background threads and report back over
channels, so the game loop never blocks on the network.

**Two-phase border handoff.** A player who is `border_margin_m` (8 m) inside
another shard's cells in every axis direction is exported:

1. the source signs a ticket and keeps authority (`prepare_export`);
2. the target verifies it and stages the entity (`Import`);
3. the target commits (`CommitTransfer`, which also carries the client's
   one-time claim secret and the ids of the edge events already applied to
   the player); only now does authority move;
4. the source releases after the commit reply, or after a status query
   confirms a commit whose reply was lost.

There is never a moment with two writers. The client is sent `Transfer`
(reliable, essential) with the target's address and key fingerprint, opens a
session there while the old one keeps its view (make before break) and claims
its player with the secret (`Claim`). Inputs wait until the claim is
answered, so the target never creates a second player for that session.

**Ghosts and short-lived overlap.** Every 50 ms a shard sends the players
within `halo_m` (160 m; keep it at least the interest radius) of a neighbour's
cells to that neighbour over UDP, signed with its handoff key. Ghosts are
read-only, expire after 600 ms without an update, and a shard never accepts a
ghost of a player it holds authority for. At a handoff the old shard keeps a
read-only residual ghost until the new owner's halo stream takes over, and
the new shard keeps showing its ghost until the claim; prioritized snapshots
announce the id change as a rename, so viewers on both sides see one
continuous entity.

**Causal edge events, exactly once.** Damage and blasts across a border are
applied only by the shard with authority over the victim:

* applications are keyed by `(event, victim)`;
* an event that reaches a player inside an open two-phase window is buffered
  and forwarded to the new owner after the commit, or applied locally if the
  export aborted;
* an event for a player that already left follows a forwarding pointer
  (60 s, at most 4 hops);
* the ids of events applied to a player travel with it in the commit, so a
  late copy of an event on the new shard is a recognised duplicate;
* the origin of a blast fans it out once to every shard whose cells it
  touches.

Every export, commit, claim, application, buffer, forward and drop is written
to the shard's audit log (`--shard-audit`), so a run can be checked offline
(`scripts/shard-audit.py`). Failed claims come from clients, so their lines
are bounded (20 a second; the rest are counted in
`claim_audits_suppressed`).

## The hard cases

**Dense hotspots vs. even spread.** A crowd splits its cell only while the
children stay at or above `min_cell_m` and the estimated border traffic stays
under the crossing budget; then the cell is hot and stays whole. Inside it,
each viewer still gets at most 64 members and 24 fresh states per frame, so
the node's fan-out is bounded by `viewers × budget`, not `viewers²`. In the
test below an 800-player crowd sat on the corner of four cells and the
rebalancer gave those cells to four shards: with the vehicles, about 22
handoffs per second in all, every one committed and claimed, no event applied
twice.

**Boundary handoff and causal edges.** Authority moves only at the commit;
events inside the window are buffered, events after it follow the forwarding
pointer, and the applied-event log moves with the entity. The test generates
blasts on players near borders and damage aimed at other shards' ghosts
(players likely to be crossing), with a slow link between shards in the
in-process test so events land inside open windows.

**LOD and extrapolation on fast movers.** Far entities get position plus
velocity every 8 frames and are extrapolated; movers above 12 m/s are
promoted a tier and weigh more. When an entity comes back to full rate the
correction is blended over 120 ms; only jumps over 4 m snap.

**Prioritization vs. starvation.** Deferral applies only to the freshness of
members that the client already has. Membership changes, renames and
keyframes are never deferred, and every member is refreshed within its tier
interval unless the forced set alone fills the budget (counted as
`stale_overflow`; the worst wait is reported as `max_since`).

**Transport behaviour under load.** Queues are capped per class with
deadlines, nothing in flight is dropped, selective acks stop retransmission
storms, and silent viewers are paused. The node degrades non-essential
updates instead of building multi-second backlogs.

## Wire additions

All are optional and negotiated: a client that does not set the new flag gets
the old frames, and a peer that does not know a new kind ignores it.

* `FLAG_PRIORITY_CAPABLE` (input flags bit 29): the client applies
  prioritized snapshots. The server sends them only with
  `--priority-snapshots`.
* `KIND_SNAPSHOT_P` (19): `tick u32, server_ms u64 (unix), base_tick u32,
  flags u8 (bit 0 keyframe, bit 1 decimetres), self_pos f32×3`, then
  `renamed: u8 count × (u16 old, u16 new)`, `removed: u8 count × u16`,
  `updates: u8 count ×` (`u16 id | 0x8000 if velocity`, `i16×3` position
  relative to `self_pos`, `u16` yaw in centidegrees, `u8` flags, optional
  `i16×3` velocity in cm/s). 30 bytes of header and three 1-byte counts, then
  4 bytes per rename, 2 per removal and 11 or 17 per update.
  Local session slots are ids below 8,192; ghosts use 8,192..=32,767.
* `KIND_REL_SACK` (20) in a `TYPE_REL_ACK` record: `next_expected u32,
  bits u64` (bit `i` = frame `next_expected + 1 + i` held).
* `KIND_TRANSFER` (21), reliable, server to client: `player_id u64,
  secret [32], key_sha256 [32], addr_len u8, addr`.
* `KIND_CLAIM` (22), reliable: client to server `player_id u64, secret [32]`;
  server to client one status byte (0 claimed, 1 unknown or expired, 2 bad
  secret).
* Mesh ghost datagram: `"PNGH", len u16, bincode GhostPacket, Ed25519
  signature [64]`.
* Mesh control (the handoff TCP framing): `CommitTransfer { player_id,
  secret, recent_events }` and `Edge(EdgeEvent)`, served by a concurrent
  listener that never holds the handoff manager across network I/O (two
  shards exporting to each other at the same moment do not deadlock).

`HandoffManager::release` now also forgets the committed record, so a player
can cross back to a shard it came from.

The client-facing parsers (prioritized snapshots, selective acks, transfer
orders) have round-trip, cut and arbitrary-byte tests in
`crates/pnet-core/tests/properties.rs` and a `cargo-fuzz` target,
`scale_frames`.

## Running it

```bash
pnet-server keygen --out keys                      # one region key (shards may share it)
pnet-server handoff-keygen --out keys/handoff-1    # one handoff key per shard
pnet-server handoff-keygen --out keys/handoff-2

pnet-server rendezvous --port 39080 --cells        # plus --cells-* to tune the planner

pnet-server serve --protocol compact --port 40101 --key keys/server.key \
  --priority-snapshots --region city \
  --shard-id 1 --shard-rendezvous 127.0.0.1:39080 \
  --shard-control 127.0.0.1:40201 --shard-mesh 127.0.0.1:40301 \
  --handoff-key keys/handoff-1.key --handoff-trust 2=keys/handoff-2.pub \
  --shard-audit logs/audit-1.jsonl
# shard 2 the same with its own ports, key and trust list

pnet-load --priority --directory 127.0.0.1:39080 --region city \
  --clients 1200 --hotspot 800,-500,-500,60 --movers 150,25 --spread 900
```

Keep the mesh control and ghost ports on a private network, like the
upstream handoff port: tickets and ghost packets are signed, but `Abort`,
`Status` and `Edge` requests are not authenticated.

`scripts/shard-scale-test.sh` runs all of it (rendezvous, `SHARDS` shards,
one swarm) and `scripts/shard-audit.py` checks the result: no `(event,
victim)` applied twice, every damage event applied once or its drop
explained, no player held by two shards, no handoff failed, no claim lost
except at the very end of the run.

## Measured

Single box: 2 vCPU and 8 GB in a cloud container, with the rendezvous, four
shards and the whole swarm on the same two cores, 60 s of load, 10 Hz input,
20 Hz snapshots, test event generator on (2 blasts and 5 damage events per
shard per second).

| | 1,200 players | 2,000 players |
| --- | --- | --- |
| Scenario | 800 in a 60 m crowd, 150 vehicles at about 25 m/s, 250 spread out | 1,500 in a 60 m crowd, 200 vehicles, 300 spread out |
| Cells at the end | 7 (1 split, 3 moves) | 16 (4 splits, 5 moves; 1 split refused, cell kept hot) |
| Handoffs | 1,322 committed, 0 failed | 2,009 committed, 0 failed |
| Handoff, export to commit (p50 / p95) | 63 / 101 ms | 215 / 348 ms |
| Client move, Transfer to claimed (p50 / p95 / max) | 127 / 215 / 417 ms | 304 / 608 / 1,837 ms |
| Claims lost | 0 (4 at the stop) | 0 (13 at the stop) |
| Edge applications, applied twice | 70,022, 0 | 73,702, 0 |
| Damage events applied once | 1,539 of 1,551 (12 victims had left) | 1,111 of 1,128 (17 had left) |
| Events buffered in a two-phase window / forwarded / duplicates caught | 9 / 16 / 4 | 27 / 35 / 17 |
| Players held by two shards | 0 | 0 |
| Snapshot rate per player (mean / p05) | 17.9 / 16.4 Hz | 8.3 / 5.3 Hz |
| Entities per viewer (mean) | 45 | 46 |
| Corrections p50 / p95 / p99 | 6 / 127 / 181 cm | 11 / 127 / 255 cm |
| Snaps (correction over 4 m) | 893 of about 1.3 M frames | 33,399 |
| Handoff corrections p95, handoff snaps | 127 cm, 322 of 62,978 renames | 215 cm, 4,315 of 134,093 |
| State age on screen p50 / p95 / p99 | 53 / 127 / 181 ms | 76 / 430 / 511 ms |
| Busiest shard: sessions, snapshot pass max | 1,010, 103 ms | 1,662, 285 ms |

The 2,000-player run had no idle CPU at all: the numbers there are the box,
not the design; correctness held anyway (nothing applied twice, no split
brain, no failed handoff). The in-process tests in `crates/pnet-core/tests/
scale.rs` cover the same paths with assertions: a crowd under a tight budget
(membership capped, bounded waits, p95 correction under 1.5 m, no snaps) and
two shards with a slow link between them (handoffs both ways, renames without
jumps, events buffered in open windows, nothing applied twice).

## Limits and next steps

* Prioritized snapshots and shard mode drive the compact world. The game
  protocol (protocol 8 with a game backend) needs the backend to adopt
  transfers: hold and release players, place a claimed player, and send
  `Transfer`. Protocol 8 snapshots now list nearby players nearest first.
* Players are handed off and ghosted; vehicles and NPCs are not yet.
* The split estimate assumes even density inside a cell, and the rebalancer
  does not price the border it creates; it learns from measured crossings
  only afterwards. In the test it split a crowd across four shards. That
  stayed correct and within the handoff budget, but a cost-aware rebalancer
  should keep a crowd whole when it can.
* Bounded staleness can be exceeded when consistency-forced updates fill the
  budget for several frames (`max_since` reached 25 frames once inside the
  crowd).
* Prioritized frames carry unix milliseconds; run NTP on shard hosts.
