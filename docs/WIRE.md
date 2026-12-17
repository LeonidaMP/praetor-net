# Wire format — PRAETOR NET/1

All integers are little-endian. `||` is concatenation. `H` is SHA-256, `H3` is
SHA3-256, `HMAC` is HMAC-SHA256 and `HKDF` is HKDF-SHA256 (RFC 5869).

## 1. Handshake

The client pins a 1,216-byte X-Wing public key (`server.pub`). The secret is
2,432 bytes (`server.key`).

The handshake starts with a **stateless cookie challenge**. The server keeps no
state until a client returns a valid cookie, so a spoofed source address cannot
fill the pending table.

### 1.1 Challenge (server → client, 32 bytes)

```text
0     4    magic "PNET"
4     1    version 3
5     1    type 5
6     2    reserved 0
8     16   cookie
24    8    time slot (Unix seconds / 10)
```

```text
cookie = HMAC(cookie_secret, "PRAETOR/1/cookie" || family || address ||
              port || time_slot)[0..16]
```

The server accepts the current and the previous slot, so a challenge that
crosses a ten-second boundary still works. A wrong cookie gets a fresh
challenge, not a reject.

### 1.2 Init (client → server, 1,196 + name + token bytes)

```text
0     4    magic "PNET"
4     1    version 3
5     1    type 1
6     2    reserved 0
8     16   client nonce
24    32   client ephemeral X25519 public key
56    1120 X-Wing ciphertext (ML-KEM-768 ct || X25519 ct)
1176  1    UTF-8 name length, 1..32
1177  n    UTF-8 name
1177+n 2   join token length, 0..118
1179+n t   join token bytes
1179+n+t 1 cookie length, 0 or 16
1180+n+t c cookie bytes
```

The first init has an empty cookie. The client answers a challenge by appending
the cookie to the same init; the nonce, ephemeral key and KEM ciphertext do not
change. The largest init is 1,351 bytes, so it fits a 1,500-byte IPv4 path. It
is larger than the IPv6 minimum MTU; keep handshake packets on a path that can
carry 1,400 bytes.

### 1.3 Accept (server → client, 92 bytes)

```text
0     4    magic "PNET"
4     1    version 3
5     1    type 2
6     2    reserved 0
8     4    connection id (random salt | slot)
12    16   server nonce
28    32   server ephemeral X25519 public key
60    32   server confirmation HMAC
```

### 1.4 Confirm (client → server, 40 bytes)

```text
0     4    magic "PNET"
4     1    version 3
5     1    type 3
6     2    reserved 0
8     32   client confirmation HMAC
```

### 1.5 Reject (server → client, 8 bytes)

```text
0     4    magic "PNET"
4     1    version 3
5     1    type 4
6     1    reserved 0
7     1    reason: 1 bad token, 2 expired, 3 name mismatch
```

The reject does not authenticate the server. A client must not treat it as a
session failure unless it is waiting for an accept.

### 1.6 Join token

The token is a URL-safe base64 string in configuration, and raw bytes on the
wire. The signed body is:

```text
0     4    magic "PJNT"
4     1    version 1
5     8    issued at, Unix seconds
13    8    expires at, Unix seconds
21    1    subject length, 0..32
22    n    UTF-8 subject, empty for any name
22+n  64   Ed25519 signature over bytes 0..22+n
```

The issuer signs with `join.key` and the shard verifies with `join.pub`. A
token with a subject must match the init name. A token with no subject is a
bearer token for any name. Tokens are not one-use: a copied token works until
it expires.

### 1.7 Key schedule

```text
ss1 = X-Wing secret               # ML-KEM-768 to server key + X25519 to its static key
ssE = X25519(client eph, server eph)
transcript = init || accept[0..60]
th = H(transcript)
ss = H3("PRAETOR-NET/1" || ss1 || ssE || th)
salt = H(client_nonce || server_nonce)
okm = HKDF(ss, salt, "PRAETOR/1/session", 96)
    = c2s (32) || s2c (32) || confirm_key (32)

confirm_s = HMAC(confirm_key, "PRAETOR/1/server-confirm" || th)
confirm_c = HMAC(confirm_key, "PRAETOR/1/client-confirm" || th)
```

Properties:

* **Hybrid:** breaking X25519 or ML-KEM-768 alone does not recover `ss`.
* **Server authentication:** only the pinned server key can produce `ss1` and a
  valid `confirm_s`.
* **Admission control:** a valid cookie is required before the server allocates
  a pending slot. A spoofed init receives one challenge and no state.
* **Join authentication:** when enabled, the shard verifies an Ed25519 token and
  its expiry before the KEM step. A token with a subject is bound to the name.
* **Forward secrecy:** `ssE` uses one-time keys destroyed after the handshake.
* **Transcript binding:** every init byte, including the cookie, the connection
  id, both nonces and the server ephemeral key are hashed.
* **Explicit confirmation:** payloads are accepted only after `confirm_c`.

No algorithm negotiation exists, so there is no downgrade path.

## 2. Record layer

```text
0     1    type: 0x10 data, 0x11 reliable, 0x12 reliable ack,
           0x14 path challenge, 0x15 path response
1     4    connection id
5     4    key epoch (starts at 0)
9     4    sequence (monotonic per sender within the epoch, starts at 0)
13    4    ack: highest received peer sequence in the current epoch
17    4    ack_bits: bit i = ack-1-i was received
21    n+16 ciphertext || Poly1305 tag
```

* Nonce = `direction (u32 LE) || epoch (u32 LE) || sequence (u32 LE)`, 12 bytes.
  `direction` is 1 for client→server and 2 for server→client.
* Key = `c2s` or `s2c` from the handshake for epoch 0. Epoch `n+1` is
  `HMAC-SHA256(key_n, "PRAETOR/1/rekey" || (n+1) as u32 LE)`.
* The 21-byte header is the AEAD associated data.
* **Overhead: 37 bytes.** There is no nonce, length, version or connection
  magic on the wire after the handshake.
* Replay window: 32 packets per epoch (the header carries a 32-bit ack bitmap).
  A sequence equal to the highest or 32 behind is rejected before decryption;
  the window advances only after the tag verifies.
* A record larger than 1,163 plaintext bytes is not sent; large messages use
  fragmentation.

### 2.1 Rekey

The sender rotates before its sequence reaches `rekey_after` records (default
2^24, about 10 minutes at 27k records/s). Epoch 0 starts at sequence 0; every
rekey also restarts the sequence, and the epoch in the header makes the new
nonce unique. The sender refuses to wrap either the epoch or the sequence
counter.

The receiver derives forward on demand. A lost keyframe cannot break the
schedule, because every record names its epoch. It keeps the last four epochs
for reordered records; an older epoch is rejected before decryption. A record
more than 64 epochs ahead is rejected without derivation, so one datagram
cannot cause unbounded HMAC work.

The chain is one-way: a later key does not reveal an earlier key. An attacker
who obtains the current key can derive future keys, but that attacker can
already read and forge the current epoch. The gain is that a long session does
not need a reconnect and the hard 2^32 nonce bound applies per epoch.

### 2.2 Why not PSEAL cells?

Praetor's PSEAL/1 envelope is 80 bytes of overhead and its transport uses
1,024-byte fixed cells (1,104 bytes on the wire). At 20 Hz and 8,000 players
that is about 176 MB/s of padding and tags before any game data. The datagram
profile drops:

* the 16-byte random nonce (sequence- and epoch-derived nonce instead),
* the 16-byte SIV prefix and the 32-byte commitment tag,
* the fixed cell and its random padding.

What remains is standard ChaCha20-Poly1305 with a unique nonce. This is not
PSEAL/1. It does not claim SIV nonce-misuse resistance or key commitment. The
handshake binds the key and both sides confirm it.

## 3. Application messages

The first plaintext byte is the kind.

| Kind | Name | Direction | Payload |
| ---: | --- | --- | --- |
| 0 | Input | C→S | `seq u32, x/y/z/yaw/pitch f32, flags u32` (29 B) |
| 1 | Snapshot | S→C | `tick u32, server_ms u64, self xyz f32, count u8, entities` |
| 2 | Welcome | S→C | `player_id u64, tick_hz u16, snapshot_hz u16, name` |
| 5 | Ping | C→S | `client_ms u32` |
| 6 | Pong | S→C | `client_ms u32, server_ms u64` |
| 7 | Hello (Game v8) | C→S | kind byte + bincode `ClientMessage::Hello` |
| 8 | Player (Game v8) | C→S | kind byte + bincode `ClientMessage::Player` |
| 9 | Snapshot (Game v8) | S→C | kind byte + bincode `ServerMessage::Snapshot` |
| 10 | Welcome (Game v8) | S→C | reliable frame, bincode `ServerMessage::Welcome` |
| 11 | Reliable ACK | both | `ack u32` |
| 12 | Fragment | both | see below |
| 14 | Snapshot ACK | C→S | `tick u32` |
| 15 | Snapshot delta | S→C | see below |
| 16 | Snapshot, RLE | S→C | kind 16 + `compress(kind 1 body)` |
| 17 | Snapshot delta, RLE | S→C | kind 17 + `compress(kind 15 body)` |
| 18 | Snapshot NACK | C→S | `last applied tick u32`, asks for a keyframe |
| 4 | Bye | C→S | empty; the session ends at once |
| 19 | State keyframe (Game v10) | S→C | see 3.5 |
| 20 | State delta (Game v10) | S→C | see 3.5 |
| 21 | State ACK (Game v10) | C→S | `frame number u32` |
| 22 | State NACK (Game v10) | C→S | `frame number u32`, asks for a keyframe |

19 to 22 hold in data records of the game protocol only. In the compact protocol
19 is a prioritized snapshot; 20 in a type 0x12 record is a selective ack, and
21 and 22 in a reliable frame are Transfer and Claim ([Scale](SCALE.md)).

The input `flags` field carries two capability bits. `1 << 31` means the client
can apply delta snapshots. `1 << 30` means it can decode the RLE variant. The
server enables either feature per session only after it sees the bit, and the
server flag `--compress-snapshots` must also be on.

### 3.1 Compact snapshot

```text
kind 1
tick u32
server_ms u64
self position: x, y, z f32   (authoritative echo)
count u8 (max 64)
for each entity:
  slot u16 (high bit set as a marker)
  dx, dy, dz i16             centimetres relative to the receiver
  yaw u16                    centidegrees
  flags u8                   gait hint
```

Size is `26 + 11 * count` bytes. The receiver's own position is included so a
client can verify synchronisation, not just count packets.

### 3.2 Delta snapshot

```text
kind 15
tick u32
server_ms u64
base_tick u32                # the snapshot the client must already hold
self x, y, z f32             # absolute echo, always present
removed_count u8
removed slots u16 each
changed_count u8
for each changed entity:
  slot u16
  field_mask u8              # 1 dx, 2 dy, 4 dz, 8 yaw, 16 flags
  present fields: i16/i16/i16/u16/u8 in mask order
```

The server uses the newest tick the client acknowledged as `base_tick`; the
client sends one ACK every second applied frame. The client keeps its last 16
applied snapshots and applies the delta to the stored snapshot named by
`base_tick`, even when it has newer frames. It must not apply the diff to the
newest state: a field can change and change back, and the diff against the old
base then carries no update for it. If the base is not in history, the client
sends kind 18 (NACK) and the server answers the next frame with a full
snapshot. A periodic keyframe (every 40 frames) bounds recovery even if the
NACK is lost. The server also keeps a compressed, optional variant: kind 17 is
`compress()` over the kind 15 body.

### 3.3 Snapshot compression

`compress` is a small run-length codec for quantised snapshots. The stream is a
`u16` original length, then runs. A literal run is a count byte `0..=127`
followed by `count+1` bytes. A repeat run is `0x80 | (n-3)` for `n` in
`3..=130` followed by the repeated byte. `decompress` rejects a stream that
overruns its declared length or ends short. The server sends the raw frame when
the compressed frame is not smaller.

### 3.4 Fragment

```text
kind 12
msg_id u32
index u16
count u16
total_len u32
data (up to 1,150 bytes)
```

Fragments are unreliable. A receiver keeps at most four partial messages, each
at most 64 fragments (about 75 KiB), and drops a set older than 2 s. A game-protocol
snapshot commonly needs two fragments. A lost fragment loses that snapshot,
which is correct: snapshots are not retransmitted.

### 3.5 State frames (protocol 10)

One frame carries the players, vehicles and NPCs one client sees, and the world
when it changed. The byte layout is in the module documentation of
[`proto10.rs`](../crates/pnet-core/src/proto10.rs). The rules:

* Frames are numbered by snapshot pass. Players and vehicles are in every frame,
  NPCs in every second one. Only a frame with all sections can be a base.
* A **keyframe** (19) needs no base. It is sent on join and after a NACK only.
* A **delta** (20) names its base: the newest frame the client confirmed. It holds
  what is new, changed or gone since then. A new entity is complete in every
  delta until the client confirms a frame that has it.
* The client confirms its newest complete frame (21) at most every 180 ms, or at
  once when it brought a new entity. It asks for a keyframe (22) when the base is
  missing. A lost frame therefore costs one frame, not a round trip.
* Positions are 2 cm steps, velocities 1 cm/s, yaw 16 bits, vehicle rotation 32
  bits. Health, armor, flags and sequence numbers are exact.
* A frame has at most 64 fragments. When more is in view, the furthest is left
  out.

## 4. Reliable frames

```text
type 0x11
kind u8
msg_id u32
ack u32        # sender's cumulative ack, 0xffffffff = none
body           # at most 900 bytes
```

The receiver buffers out-of-order ids, delivers in order, drops duplicates and
answers with type 0x12 `kind 11, ack u32`. The sender removes every id at or
below the ack. When the receiver holds frames beyond a gap it also sends a
selective ack in its own type 0x12 record, `kind 20, next_expected u32,
bits u64` (bit i = frame next_expected + 1 + i held); the sender stops
resending those. A peer that predates it ignores the unknown body. Retry is
250 ms; after 24 attempts once a second; a frame unacknowledged for 15 s closes
the session. At most 256 frames are in flight. A body is at most 900 bytes, so
game-protocol Welcome truncates its peer roster to fit one frame; the
snapshots carry the full names. Welcome, Transfer, Claim and control events
use this channel.

## 5. Path validation

A session is bound to its validated source address. When a record decrypts from
a new address, the server sends type `0x14` with a random 16-byte nonce to that
address. The peer answers with type `0x15` and the same 16 bytes. Only then does
the session switch; the old address stays authoritative until the echo. A
record from the old address after the switch starts a new challenge and is not
processed.

This handles NAT rebinding and client-side address changes. It does not perform
hole punching or discover a path through a symmetric NAT; a rendezvous service
can tell a client which shard to reach, but the network must allow the packet.

## 6. Shard handoff ticket

A handoff ticket is bincode over this shape, then signed with Ed25519 by the
source shard:

```text
version u8
source ShardId (u32)
target ShardId (u32)
entity: player_id u64, slot u32, name String, position [f32;3], yaw f32,
        health i32, character_hash u64, model u32
issued_at u64
expires_at u64
signature [u8;64]
```

The signature covers all fields before it. The target validates the signature,
its own shard id, the lifetime and the entity fields before staging the entity.
Authority moves only when the target commits; an aborted handoff leaves the
source authoritative. The ticket is at most 4 KiB and lives at most 300 seconds.

## 7. Scale-out messages

[SCALE.md](SCALE.md#wire-additions) has the details; in short:

* Input flags bit 29 (`FLAG_PRIORITY_CAPABLE`): the client applies
  prioritized snapshots.
* Kind 19, prioritized snapshot: `tick u32, server_ms u64, base_tick u32,
  flags u8, self_pos f32×3`, renamed `u8 × (u16, u16)`, removed `u8 × u16`,
  updates `u8 ×` (`u16 id | 0x8000 velocity`, `i16×3 rel`, `u16 yaw`,
  `u8 flags`, optional `i16×3 cm/s`). A keyframe lists every member; a delta
  names its acknowledged base.
* Kind 21, Transfer (reliable, server to client): `player_id u64,
  secret [32], key_sha256 [32], addr_len u8, addr`.
* Kind 22, Claim (reliable): client to server `player_id u64, secret [32]`;
  the answer is one status byte (0 claimed, 1 unknown or expired, 2 bad
  secret).
* Ghosts between shards (UDP): `"PNGH", len u16, bincode payload, Ed25519
  signature [64]`.

## 8. Limits

* Key epoch: 2^24 records by default, 2^32 hard ceiling. A sender rekeys before
  either counter wraps.
* Session id: 32 bits, with 13 bits of slot and 19 bits of per-run salt.
* Compact snapshot entities: 64 maximum, 24 in the scale test.
* Compact snapshot: 26 + 64 × 11 = 730 bytes worst case, under one datagram.
* game-protocol snapshot: up to 64 fragments, 64 KiB reassembly cap.
* Names: 1..32 UTF-8 bytes, control characters removed.
* Handoff ticket: 4 KiB and 300 s.
* Prioritized snapshot: 30 + 3 + 17 × 64 = 1,121 bytes for a full keyframe of
  64 moving members; larger ones fragment.
* Cookie: 16 bytes, 10 s slot, current and previous slot accepted.
