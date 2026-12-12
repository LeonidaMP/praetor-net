# Release status — PRAETOR NET/1

This page records what is built in version 0.1.0, how it is tested, and what is
still open. Every code item below is in this build. Two gates are external: an
independent audit and human soak runs.

## 1. Signed, short-lived join tokens — implemented

`pnet-core` verifies an Ed25519 token on a worker queue. The packet thread keeps
the per-IP budget and allocates a slot only after a valid result. Tokens can
bind a name, have a fixed TTL and are checked for expiry. Tests cover missing,
expired and wrong-name tokens. Local runs: an 8,192-client bad-token flood
admitted nobody; a 10,000-client run filled the verify queue and counted the
drops; 200 valid clients then joined on the same server. These token-run reports
are not archived in `docs/benchmarks/`. Tokens are still bearer credentials;
one-use tokens need a replay store and are out of scope.

## 2. In-place rekey and sequence rollover — implemented

The 21-byte record header carries a 32-bit key epoch. The next key is
`HMAC-SHA256(current, "PRAETOR/1/rekey" || epoch)`; both sides derive the chain
without a handshake. A sender rotates before 2^24 records by default
(`rekey_records` in `ServerConfig`), restarts its sequence and keeps the epoch
in every header. A receiver derives forward on demand, keeps four old epochs
for reordered records and rejects an epoch more than 64 ahead. Tests cover the
rollover, a lost keyframe chain, old-epoch rejection and a sequence reset that
does not reuse a nonce.

The wire cannot be made to emit 2^32 records in a test. The boundary is enforced
by the counter check and the epoch jump limit; a multi-hour high-rate soak is
not part of this run.

## 3. Congestion control, pacing and send budgets — implemented

`flow.rs` holds a loss-based target rate, a 2-256 packet congestion window and a
token bucket. Snapshots are paced per session. The current loopback 8,192-client
run measured 17.44 Hz per client (p05 17.05); an earlier build measured 18.55 Hz.
The 15 Hz p05 bar is the regression gate in `pnet-load`.

## 4. Delta snapshots and optional compression — implemented

A client sets `FLAG_DELTA_CAPABLE` on input. The server then sends a delta named
by base tick, with the absolute own position, removed slots and a field mask per
changed entity. The client applies the delta to the exact base in its 16-frame
history. If the base is not there, it sends a NACK and the next frame is a
keyframe; a keyframe also arrives every 40 frames. A second flag enables an
optional RLE variant, and the server sends it only when it is smaller. AFK or
static peers cost a few bytes per frame instead of 11.

Tests cover the encoder and decoder, a lost baseline, NACK recovery, the RLE
round-trip and a real client applying deltas at 100 Hz. The 8,192-client rerun
measured 17.442 Hz per client (p05 17.05), all synced and zero errors; 92.3% of
server snapshots were deltas. The base is the newest snapshot the client
acknowledged, so a lost delta does not break the chain. An earlier 60 s-lifetime
report showed 46.7%; its extra 20 s after the load were keyframes to idle
sessions until the idle timeout, not ACK failures. Raw reports: `docs/benchmarks/load-8192-delta.json`
and `server-8192-delta.json`.

## 5. Stateless handshake cookies — implemented

The server sends a 32-byte challenge before it allocates a pending slot:
`HMAC(cookie_secret, address || port || ten-second slot)`, current and previous
slot accepted. A spoofed flood gets one challenge and fills no slot; a test sends
32 cookie-less inits and asserts 32 challenges, zero handshakes and zero
sessions. A real client answers in one retry and joins. Cookies are authentication
of reachability only, not identity.

## 6. Rebinding, migration and path validation — implemented

A valid record from a new address starts an encrypted path challenge to that
address. The old address stays authoritative until the peer echoes the nonce.
After the switch, a record from the old path starts a fresh challenge and is not
processed. `Client::rebind()` moves the local socket without a new handshake.
The integration test rebinds a live client and asserts the session keeps
receiving snapshots and the server records a migration. This is not NAT hole
punching; a symmetric NAT still needs another mechanism.

## 7. Cross-shard handoff and rendezvous — implemented as a transport + service

`pnet_core::handoff` defines a signed, expiring export ticket and a two-sided
state machine: the source keeps authority while it prepares, the target verifies
and stages, and only `commit` moves authority. A duplicate import fails; an abort
leaves the source authoritative. Tests cover the happy path, tampering, expiry,
wrong target, duplicate and abort.

`pnet_core::handoff_transport` carries Hold, Import, Commit, Abort, Status and a
loopback-only Export over framed TCP. A target verifies the ticket against a
pinned source key before staging and accepts several `--handoff-trust
SHARD_ID=PATH` sources. The source must hold the entity before export and
releases only after the commit reply. If that reply is lost, a Status query
decides the result. Staged imports expire with the ticket. The two-process test
starts two `pnet-server` binaries, sends one entity from shard 1 to shard 2,
checks that the target holds it, the source released it, a duplicate export is
rejected, an untrusted source is rejected and the target's JSONL report recorded
the commit. `pnet-server serve --handoff-port ...` starts the listener;
`--handoff-report` writes committed entities; `handoff-keygen` creates the
Ed25519 keypair. The game adapter still owns placing the committed entity in its
world through the commit hook.

`pnet_core::rendezvous` keeps shard health, capacity and load. `pnet-server
rendezvous` serves `/v1/register`, `/v1/heartbeat`, `/v1/lookup` and `/v1/health`.
Lookup picks a healthy shard with enough free slots and the lowest load.

## 8. Metrics and structured tracing — implemented

The packet loop publishes counters to `pnet_core::metrics::Metrics` once per
second. `pnet-server --metrics` serves Prometheus text at `/metrics` on a
loopback port with the admin bearer token, and refuses a non-loopback bind. The
per-second JSON status line is unchanged. Handshake, token-verify and snapshot
passes emit `tracing` spans; `RUST_LOG=debug` shows them with the existing
subscriber.

## 9. Fuzzing and property tests — implemented; audit open

`fuzz/` is a standalone `cargo-fuzz` workspace with six targets: init parsing,
record decryption, snapshots (compact, delta and compression), input with
fragments, join tokens, and the scale-out frames (prioritized snapshots,
selective acks and transfer orders). `crates/pnet-core/tests/properties.rs` runs deterministic
encode/decode, tamper, rekey-boundary and arbitrary-byte tests. A nightly GitHub
workflow runs each target for 60 seconds. CI runs the workspace tests in release
mode.

**Open:** an independent security audit. The new rekey and cookie code should be
reviewed by someone outside this repository. No audit report exists yet.

## 10. Soak and WAN profiles — profiles implemented; human runs open

`pnet-load --profile cable|wan|lossy|mobile` applies fixed loss and jitter
presets. Reports include p05/p50 per-client Hz, sessions below the bar, synced
count, RSS on Linux and a pass flag. `scripts/soak.sh` runs one shard per
profile for two hours and writes `out/soak-<profile>-{load,server}.json`. Short
synthetic runs: WAN 18.00 Hz (p05 17.0), lossy 17.14 Hz (p05 15.0), mobile
16.70 Hz (p05 15.3, 100 clients, 10 s). All pass the 15 Hz p05 gate at these
sample sizes. A 20-client, 3-second mobile sample failed at p05 14.0 before the
100-client run; it is a small-sample result, not a stable pass. The lossy run
initially exposed a delta-chain stall at 11 Hz; the ACK-based base and the
client history apply fixed it.

**Open:** two-hour runs with real human clients on every profile. Synthetic bots
prove the transport and the server loop, not gameplay.

## 1.0 gates

- [x] Every code workstream is in the build and has a test.
- [x] The wire format is documented in `WIRE.md` at version 3.
- [ ] An independent audit finds no open critical or high issue.
- [ ] Two-hour human soak runs pass on cable, WAN, lossy and mobile profiles.
- [x] The 8,192-client benchmark is rerun with delta snapshots and recorded.
