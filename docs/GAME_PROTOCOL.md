# Game protocol

Versions 9 and 10 differ only in how state travels. Version 9 sends the
`Snapshot` and `NpcSnapshot` messages below. Version 10 sends
[state frames](WIRE.md#35-state-frames-protocol-10): only what changed, for
players, vehicles, NPCs and the world together. A shard serves both.

The optional game protocol is a generic, transport-agnostic wire schema for an
open-world game. It is defined in
[`crates/pnet-core/src/game_protocol.rs`](../crates/pnet-core/src/game_protocol.rs)
and re-exported through `pnet_core::proto8`.

It is not a game server, a game client or a game adapter. It is the contract
between them.

## Why a separate schema?

The compact protocol proves raw transport and sync with the smallest possible
payload. A real game needs more: names, models, vehicles, seats, NPCs, chat,
voice and events. The game protocol adds those without changing the record
layer, handshake or session model.

The stack can run in either mode:

| Mode | Use |
| --- | --- |
| `compact` | Transport tests, benchmarks, custom state with a small fixed schema |
| `game` | A host adapter that needs the full open-world schema |

## Message flow

```text
client                              server
  |---- reliable Hello ------------->|
  |<--- reliable Welcome ------------|
  |---- unreliable Player ---------->|
  |<--- unreliable Snapshot ---------|
  |---- unreliable Vehicle --------->|
  |<--- reliable VehicleEvent -------|
  |---- reliable NpcClaim ---------->|
  |<--- reliable NpcClaimed ---------|
  |<--- unreliable NpcSnapshot ------|
```

### Hello

The client sends its protocol version and name on the reliable channel after
the handshake. The join token is carried in the handshake init, not in Hello;
the handshake token is the admission decision. A server can reject the client
with a reliable `Kick`.

### Welcome

The Welcome carries the assigned player id, tick rate, snapshot rate, server
name, admin flag, a bounded peer roster and an initial world snapshot. The peer
roster is truncated so the whole Welcome always fits one reliable frame; the
snapshots carry the full set of visible names.

### Player

The client sends position, velocity, yaw, pitch, health, armour, weapon, flags
and seat state. `weapon` is a weapon class id in 0..255. The server validates
sequence order, movement limits and the weapon id range. The receiver's own
snapshot always includes the authoritative echo, so the client can verify sync.

### Snapshot

A snapshot contains the players, vehicles and world metadata visible to one
recipient. Large snapshots use unreliable fragments. A lost fragment drops that
snapshot; the next one replaces it.

### Vehicles and NPCs

- Vehicles have claims, seats, model keys and removal events.
- NPCs have claims, owner handover, state batches and removal events.
- Claims and events are reliable. High-rate state is unreliable.
- The reference server implements the ownership and interest logic needed to
  prove the protocol. Game rules remain the adapter's responsibility.

### Chat, voice and application data

- Chat and application messages use the reliable channel (`KIND_APP8`).
- Voice uses unreliable packets; large PCM frames are encoded by the host and
  carried as packets, with fragmentation when needed.
- `send_raw_reliable` and `send_raw_data` are available for adapter-specific
  frames. Keep custom kinds above the reserved range.

## Wire mapping

| Object | Transport |
| --- | --- |
| `ClientMessage::Hello` | reliable, one frame |
| `ServerMessage::Welcome` | reliable, one frame |
| `ClientMessage::Player` | unreliable, one datagram |
| `ServerMessage::Snapshot` | unreliable, fragmented above one datagram |
| `ClientMessage::Vehicle` | unreliable |
| `ClientMessage::NpcClaim` | reliable |
| `ServerMessage::NpcClaimed` | reliable, sender only |
| `ServerMessage::NpcSnapshot` | unreliable, about 10 Hz |
| Chat / events | reliable |
| Voice | unreliable |

The game protocol uses bincode with fixed-int encoding and a 75 KiB decode
limit. Every length is bounded before allocation.

## Coordinates

- Game protocol: **x/y ground, z up**
- Internal world: **x/z ground, y up**
- Conversion happens only in `proto8::to_game_position` and
  `proto8::from_game_position`.

## Limits

| Limit | Value |
| --- | ---: |
| Protocol versions | 9 and 10 |
| Players on one shard | 8,192 (`--sessions`, default 2,048) |
| Vehicles in the schema | 1,000 |
| Vehicle seats | 16 |
| Reliable body | 900 bytes |
| Fragment count | 64 |
| Fragment reassembly | 2 s |
| Decode limit | 75,000 bytes |

8,192 is the number of session slots. How many players a shard carries at 20 Hz
depends on the machine and the view limits; see [CAPACITY.md](CAPACITY.md).

## Adapter responsibilities

A game adapter must:

1. Map its local player transform and state to `PlayerInput`.
2. Map vehicle and NPC state to the schema.
3. Apply incoming snapshots with interpolation and local prediction.
4. Enforce game rules, anti-cheat and account policy.
5. Decide which entities are relevant; the server's interest radius is a
   transport-level filter, not a gameplay rule.
6. Persist state if the game needs persistence; pnet does not.

pnet is responsible for encrypted delivery, session lifecycle, the authoritative
world, interest filtering, snapshot scheduling, reliable control and
fragmentation.

## Testing

The game protocol has unit tests for:

- Hello and Welcome round-trips
- Player input axis conversion
- a busy Welcome fitting one reliable frame
- snapshot decoding and self inclusion

The integration suite starts a real encrypted server and two real clients. It
checks identity retention, peer visibility, chat relay, vehicle claims, seat
state, `PlayerLeft` and the compact/game protocol boundary.

Run:

```bash
cargo test --release
```
