//! Per-session keys, replay windows and the small reliable channel used for
//! Welcome and chat/event messages.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};

use crate::flow::FlowControl;
use crate::packet::{RxKey, TxKey, TYPE_REL};
use crate::proto::{self, Reliable, Snapshot};
use crate::proto10::StateEncoder;

pub const RELIABLE_RTO_MS: u64 = 250;
/// A frame sent this often is retried once a second from then on.
pub const RELIABLE_MAX_ATTEMPTS: u32 = 24;
/// A reliable message unanswered for this long ends the session. It is never
/// skipped: the receiver takes messages strictly in order, so one given up on
/// would silently block every later one.
pub const RELIABLE_DEAD_MS: u64 = 20_000;
pub const MAX_RELIABLE_BODY: usize = 900;
/// Snapshots kept per delta-capable session. The base is the newest snapshot
/// the client acknowledged, so 16 frames cover about 0.8 s at 20 Hz, more than
/// a WAN round trip plus a lost ack.
pub const SNAPSHOT_HISTORY: usize = 16;

/// A new source address that has not yet answered a path challenge.
pub struct PathCandidate {
    pub addr: SocketAddr,
    pub nonce: [u8; 16],
    pub created_ms: u64,
}

pub struct Session {
    pub conn: u32,
    pub slot: u32,
    pub addr: SocketAddr,
    pub name: String,
    pub player_id: u64,
    pub tx: TxKey,
    pub rx: RxKey,
    pub rel_tx: ReliableTx,
    pub rel_rx: ReliableRx,
    pub confirmed: bool,
    pub joined: bool,
    /// The peer profile (character/model) has been sent to the other clients.
    pub identity_sent: bool,
    pub last_seen_ms: u64,
    /// The client said goodbye: remove the session without the idle timeout.
    pub leaving: bool,
    pub created_ms: u64,
    pub last_send_ms: u64,
    pub last_input_seq: u32,
    pub frag_msg: u32,
    pub last_welcome_ms: u64,
    /// The game Welcome was acknowledged, so snapshots can start.
    pub welcome_acked: bool,
    /// Reliable id of the Welcome frame, or `u32::MAX` while it waits.
    pub welcome_msg_id: u32,
    /// Time the Welcome was queued, for the acknowledgement latency.
    pub welcome_at_ms: u64,
    pub rtt_ms: u32,
    pub snapshots_sent: u64,
    pub inputs: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub violations: u64,
    pub last_voice_ms: u64,
    pub flow: FlowControl,
    /// The client declared that it can apply delta snapshots.
    pub delta_enabled: bool,
    /// The client declared that it can decompress snapshots.
    pub compress_enabled: bool,
    /// Recent snapshots, newest last. A delta is encoded against the newest
    /// one the client acknowledged, not against the last one sent, so one lost
    /// delta does not break the chain.
    pub snapshot_history: std::collections::VecDeque<Snapshot>,
    /// Snapshot frames sent since the last full keyframe.
    pub snapshot_frames: u32,
    /// The newest snapshot tick the client confirmed.
    pub snapshot_ack_tick: u32,
    /// True after any snapshot ack. Before that, the first frame is a keyframe.
    pub snapshot_acked: bool,
    /// The client could not apply a delta and asked for a keyframe.
    pub force_keyframe: bool,
    /// Set when the client joined with the protocol 10 state wire.
    pub state10: Option<Box<StateEncoder>>,
    /// Pending source-address validation. The old address stays authoritative
    /// until the challenge is answered.
    pub path_candidate: Option<PathCandidate>,
    /// The client declared that it applies prioritized snapshots, and the
    /// server runs with them enabled.
    pub priority_enabled: bool,
    /// Interest state for prioritized snapshots (created on first use).
    pub interest: Option<Box<crate::interest::ViewerState>>,
    /// The player's authority moved to another shard; this session only
    /// watches until the client has moved, and its inputs are ignored.
    pub transfer_out: bool,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conn: u32,
        slot: u32,
        addr: SocketAddr,
        name: String,
        keys: crate::crypto::SessionKeys,
        now_ms: u64,
        snapshot_hz: u32,
        rekey_records: u32,
    ) -> Self {
        use crate::packet::{DIR_C2S, DIR_S2C};
        Self {
            conn,
            slot,
            addr,
            name,
            player_id: slot as u64 + 1,
            tx: TxKey::with_rekey_after(&keys.s2c, DIR_S2C, rekey_records),
            rx: RxKey::new(&keys.c2s, DIR_C2S),
            rel_tx: ReliableTx::default(),
            rel_rx: ReliableRx::default(),
            confirmed: true,
            joined: false,
            identity_sent: false,
            last_seen_ms: now_ms,
            leaving: false,
            created_ms: now_ms,
            last_send_ms: now_ms,
            last_input_seq: 0,
            frag_msg: 1,
            last_welcome_ms: 0,
            welcome_acked: true,
            welcome_msg_id: u32::MAX,
            welcome_at_ms: 0,
            rtt_ms: 0,
            snapshots_sent: 0,
            inputs: 0,
            bytes_in: 0,
            bytes_out: 0,
            violations: 0,
            last_voice_ms: 0,
            flow: FlowControl::new(snapshot_hz, now_ms),
            delta_enabled: false,
            compress_enabled: false,
            snapshot_history: std::collections::VecDeque::with_capacity(SNAPSHOT_HISTORY),
            snapshot_frames: 0,
            snapshot_ack_tick: 0,
            snapshot_acked: false,
            force_keyframe: false,
            state10: None,
            path_candidate: None,
            priority_enabled: false,
            interest: None,
            transfer_out: false,
        }
    }
}

impl Session {
    pub fn send_plain(
        &mut self,
        socket: &UdpSocket,
        ty: u8,
        plain: &[u8],
        now_ms: u64,
    ) -> io::Result<usize> {
        let addr = self.addr;
        self.send_plain_to(socket, ty, addr, plain, now_ms)
    }

    /// Send to an explicit address. Used for a path challenge before the new
    /// address becomes authoritative.
    pub fn send_plain_to(
        &mut self,
        socket: &UdpSocket,
        ty: u8,
        addr: SocketAddr,
        plain: &[u8],
        now_ms: u64,
    ) -> io::Result<usize> {
        let seq = self.tx.next_seq();
        let (ack, bits) = self.rx.ack();
        let packet = self
            .tx
            .seal(ty, self.conn, ack, bits, plain)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
        let n = socket.send_to(packet, addr)?;
        self.bytes_out += n as u64;
        self.flow.on_sent(seq, n, now_ms);
        Ok(n)
    }

    /// Send every reliable frame whose retransmit timer is due.
    pub fn send_due_reliable(&mut self, socket: &UdpSocket, now_ms: u64) -> io::Result<usize> {
        let due = self.rel_tx.due(now_ms);
        let mut total = 0usize;
        for id in due {
            let Some(frame) = self.rel_tx.frame(id).map(|f| f.to_vec()) else {
                continue;
            };
            total += self.send_plain(socket, TYPE_REL, &frame, now_ms)?;
        }
        Ok(total)
    }
}

/// Delivery class of a reliable message.
///
/// The class decides when a queued message enters the in-flight window and
/// what overload does to it. A message gets its id only when it enters the
/// window, so dropping a queued message never leaves a hole that would stall
/// the receiver's in-order delivery. A message in flight is never dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelClass {
    /// Session control: Welcome, Hello, Transfer, Claim. Never dropped. A
    /// session whose essential backlog overflows is closed instead.
    Essential,
    /// Game events (joins, damage, chat). Bounded queue and deadline: under
    /// overload the oldest waiting ones are dropped.
    Gameplay,
    /// Nice to have (cosmetic effects, rosters). Short deadline, small cap,
    /// admitted after gameplay.
    Cosmetic,
}

impl RelClass {
    pub const ALL: [RelClass; 3] = [RelClass::Essential, RelClass::Gameplay, RelClass::Cosmetic];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            RelClass::Essential => "essential",
            RelClass::Gameplay => "gameplay",
            RelClass::Cosmetic => "cosmetic",
        }
    }

    /// The default class of a pnet message kind.
    pub fn for_kind(kind: u8) -> RelClass {
        match kind {
            proto::KIND_WELCOME
            | proto::KIND_WELCOME8
            | proto::KIND_HELLO8
            | proto::KIND_TRANSFER
            | proto::KIND_CLAIM => RelClass::Essential,
            _ => RelClass::Gameplay,
        }
    }
}

/// Queue policy of one reliable sender.
#[derive(Clone, Copy, Debug)]
pub struct RelPolicy {
    /// Frames in flight (sent, not acknowledged). Below the receiver's
    /// 1,024-frame window, so nothing in flight is ever outside it.
    pub window: usize,
    /// Waiting messages per class.
    pub max_queued: [usize; 3],
    /// Waiting bytes per class.
    pub max_queued_bytes: [usize; 3],
    /// How long a message may wait before it is dropped; 0 = never.
    pub deadline_ms: [u64; 3],
    /// Gameplay messages admitted per cosmetic one when both wait.
    pub gameplay_per_cosmetic: u32,
    /// A frame unacknowledged this long means the peer is gone or broken:
    /// the sender reports itself overflowed and the session is closed.
    pub stall_ms: u64,
}

impl Default for RelPolicy {
    fn default() -> Self {
        Self {
            window: 256,
            max_queued: [4096, 2048, 256],
            max_queued_bytes: [4 << 20, 2 << 20, 256 << 10],
            deadline_ms: [0, 3_000, 500],
            gameplay_per_cosmetic: 4,
            stall_ms: 30_000,
        }
    }
}

/// Counters of one reliable sender. Summed over sessions in the server report.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct RelStats {
    pub enqueued: [u64; 3],
    pub admitted: [u64; 3],
    pub dropped_deadline: [u64; 3],
    pub dropped_cap: [u64; 3],
    /// Retransmissions skipped because a selective ack reported the frame.
    pub sacked_skips: u64,
    /// Frames that reached the attempt limit. They stay in flight with a
    /// one-second timer: dropping one would stall the in-order receiver.
    pub stalled: u64,
    /// Longest wait in the queue of an admitted message, in ms.
    pub max_wait_ms: u64,
    pub peak_queued: u64,
    pub peak_in_flight: u64,
}

impl RelStats {
    pub fn add(&mut self, other: &RelStats) {
        for i in 0..3 {
            self.enqueued[i] += other.enqueued[i];
            self.admitted[i] += other.admitted[i];
            self.dropped_deadline[i] += other.dropped_deadline[i];
            self.dropped_cap[i] += other.dropped_cap[i];
        }
        self.sacked_skips += other.sacked_skips;
        self.stalled += other.stalled;
        self.max_wait_ms = self.max_wait_ms.max(other.max_wait_ms);
        self.peak_queued = self.peak_queued.max(other.peak_queued);
        self.peak_in_flight = self.peak_in_flight.max(other.peak_in_flight);
    }
}

struct Waiting {
    kind: u8,
    body: Vec<u8>,
    ack: Option<u32>,
    at_ms: u64,
}

struct PendingFrame {
    frame: Vec<u8>,
    last_ms: u64,
    first_ms: u64,
    attempts: u32,
    /// A selective ack reported this frame: the receiver holds it.
    sacked: bool,
}

/// After the attempt limit a frame is retried at this slower pace.
const STALLED_RTO_MS: u64 = 1_000;

pub struct ReliableTx {
    next_id: u32,
    pending: BTreeMap<u32, PendingFrame>,
    queues: [std::collections::VecDeque<Waiting>; 3],
    queued_bytes: [usize; 3],
    policy: RelPolicy,
    cosmetic_credit: u32,
    overflowed: bool,
    queue_overflowed: bool,
    stall_overflowed: bool,
    pub enqueued: u64,
    pub retransmits: u64,
    /// Messages dropped while waiting (deadline or cap). Never one in flight.
    pub dropped: u64,
    pub stats: RelStats,
}

impl Default for ReliableTx {
    fn default() -> Self {
        Self::with_policy(RelPolicy::default())
    }
}

impl ReliableTx {
    pub fn with_policy(policy: RelPolicy) -> Self {
        Self {
            next_id: 0,
            pending: BTreeMap::new(),
            queues: Default::default(),
            queued_bytes: [0; 3],
            policy: RelPolicy {
                window: policy.window.clamp(1, 1000),
                ..policy
            },
            cosmetic_credit: 0,
            overflowed: false,
            queue_overflowed: false,
            stall_overflowed: false,
            enqueued: 0,
            retransmits: 0,
            dropped: 0,
            stats: RelStats::default(),
        }
    }

    pub fn policy(&self) -> RelPolicy {
        self.policy
    }

    /// Queue a message in the class its kind implies. Returns the message id
    /// when it entered the window at once, `u32::MAX` while it waits.
    pub fn enqueue(&mut self, kind: u8, body: &[u8], ack: Option<u32>, now_ms: u64) -> u32 {
        self.enqueue_class(kind, body, RelClass::for_kind(kind), ack, now_ms)
    }

    /// Queue a message in an explicit class. See [`ReliableTx::enqueue`].
    pub fn enqueue_class(
        &mut self,
        kind: u8,
        body: &[u8],
        class: RelClass,
        ack: Option<u32>,
        now_ms: u64,
    ) -> u32 {
        let index = class.index();
        self.enqueued += 1;
        self.stats.enqueued[index] += 1;
        // Room in the window means nothing waits: admission keeps the queues
        // empty whenever the window has space. Admit directly, in order.
        if self.pending.len() < self.policy.window && self.queued() == 0 {
            self.stats.admitted[index] += 1;
            return self.admit_one(kind, body.to_vec(), ack, now_ms);
        }
        let len = body.len();
        if class != RelClass::Essential {
            while !self.queues[index].is_empty()
                && (self.queues[index].len() >= self.policy.max_queued[index]
                    || self.queued_bytes[index] + len > self.policy.max_queued_bytes[index])
            {
                // The oldest waiting message goes: a newer one carries the
                // fresher state, and the receiver never sees a gap.
                if let Some(old) = self.queues[index].pop_front() {
                    self.queued_bytes[index] -= old.body.len();
                    self.stats.dropped_cap[index] += 1;
                    self.dropped += 1;
                }
            }
        } else if self.queues[index].len() >= self.policy.max_queued[index]
            || self.queued_bytes[index] + len > self.policy.max_queued_bytes[index]
        {
            // An essential message cannot be dropped. Keep it and report
            // the overflow; the owner closes the session.
            self.overflowed = true;
            self.queue_overflowed = true;
        }
        self.queued_bytes[index] += len;
        self.queues[index].push_back(Waiting {
            kind,
            body: body.to_vec(),
            ack,
            at_ms: now_ms,
        });
        let queued = self.queued() as u64;
        self.stats.peak_queued = self.stats.peak_queued.max(queued);
        self.admit(now_ms);
        u32::MAX
    }

    fn admit_one(&mut self, kind: u8, body: Vec<u8>, ack: Option<u32>, now_ms: u64) -> u32 {
        let msg_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let frame = Reliable {
            msg_id,
            ack: ack.unwrap_or(u32::MAX),
            kind,
            body,
        }
        .encode();
        self.pending.insert(
            msg_id,
            PendingFrame {
                frame,
                // Due immediately: the first send must not wait one RTO.
                last_ms: now_ms.saturating_sub(RELIABLE_RTO_MS),
                first_ms: now_ms,
                attempts: 0,
                sacked: false,
            },
        );
        let in_flight = self.pending.len() as u64;
        self.stats.peak_in_flight = self.stats.peak_in_flight.max(in_flight);
        msg_id
    }

    /// Drop waiting messages past their deadline, then fill the window:
    /// essential first, then gameplay and cosmetic by their weight.
    fn admit(&mut self, now_ms: u64) {
        for class in [RelClass::Gameplay, RelClass::Cosmetic] {
            let index = class.index();
            let deadline = self.policy.deadline_ms[index];
            if deadline == 0 {
                continue;
            }
            while let Some(front) = self.queues[index].front() {
                if now_ms.saturating_sub(front.at_ms) <= deadline {
                    break;
                }
                let old = self.queues[index].pop_front().expect("front exists");
                self.queued_bytes[index] -= old.body.len();
                self.stats.dropped_deadline[index] += 1;
                self.dropped += 1;
            }
        }
        while self.pending.len() < self.policy.window {
            let essential = RelClass::Essential.index();
            let gameplay = RelClass::Gameplay.index();
            let cosmetic = RelClass::Cosmetic.index();
            let index = if !self.queues[essential].is_empty() {
                essential
            } else if !self.queues[gameplay].is_empty()
                && (self.queues[cosmetic].is_empty()
                    || self.cosmetic_credit < self.policy.gameplay_per_cosmetic)
            {
                self.cosmetic_credit += 1;
                gameplay
            } else if !self.queues[cosmetic].is_empty() {
                self.cosmetic_credit = 0;
                cosmetic
            } else {
                break;
            };
            let waiting = self.queues[index].pop_front().expect("queue is not empty");
            self.queued_bytes[index] -= waiting.body.len();
            self.stats.admitted[index] += 1;
            let waited = now_ms.saturating_sub(waiting.at_ms);
            self.stats.max_wait_ms = self.stats.max_wait_ms.max(waited);
            self.admit_one(waiting.kind, waiting.body, waiting.ack, now_ms);
        }
    }

    pub fn retake(&mut self, msg_id: u32) -> Option<&[u8]> {
        if let Some(p) = self.pending.get_mut(&msg_id) {
            p.attempts = 0;
            p.last_ms = 0;
            return Some(&p.frame);
        }
        None
    }

    pub fn ack(&mut self, ack_id: u32) -> usize {
        if ack_id == u32::MAX {
            return 0;
        }
        let done: Vec<u32> = self.pending.range(..=ack_id).map(|(id, _)| *id).collect();
        for id in &done {
            self.pending.remove(id);
        }
        done.len()
    }

    /// Selective ack: everything before `next_expected` arrived, and bit `i`
    /// of `bits` reports frame `next_expected + 1 + i`. Reported frames are
    /// not sent again; they leave the window with the cumulative ack.
    pub fn sack(&mut self, next_expected: u32, bits: u64) -> usize {
        let mut done = 0;
        if next_expected > 0 {
            done = self.ack(next_expected - 1);
        }
        for i in 0..64u32 {
            if bits & (1u64 << i) == 0 {
                continue;
            }
            let id = next_expected.wrapping_add(1 + i);
            if let Some(p) = self.pending.get_mut(&id) {
                p.sacked = true;
            }
        }
        done
    }

    pub fn note_sent(&mut self, id: u32, now_ms: u64) {
        if let Some(p) = self.pending.get_mut(&id) {
            p.last_ms = now_ms;
            p.attempts = p.attempts.max(1);
        }
    }

    pub fn due(&mut self, now_ms: u64) -> Vec<u32> {
        self.admit(now_ms);
        let mut out = Vec::new();
        for (id, p) in self.pending.iter_mut() {
            let rto = if p.attempts >= RELIABLE_MAX_ATTEMPTS {
                STALLED_RTO_MS
            } else {
                RELIABLE_RTO_MS
            };
            if now_ms.saturating_sub(p.last_ms) < rto {
                continue;
            }
            if now_ms.saturating_sub(p.first_ms) > self.policy.stall_ms {
                self.overflowed = true;
                self.stall_overflowed = true;
            }
            if p.sacked {
                self.stats.sacked_skips += 1;
                p.last_ms = now_ms;
                continue;
            }
            if p.attempts == RELIABLE_MAX_ATTEMPTS {
                self.stats.stalled += 1;
            }
            p.last_ms = now_ms;
            if p.attempts > 0 {
                self.retransmits += 1;
            }
            p.attempts += 1;
            out.push(*id);
        }
        out
    }

    /// The other side has not confirmed the oldest message for so long that
    /// the session is dead, even if other packets still arrive.
    pub fn stalled(&self, now_ms: u64) -> bool {
        self.pending
            .values()
            .next()
            .is_some_and(|p| now_ms.saturating_sub(p.first_ms) > RELIABLE_DEAD_MS)
    }

    pub fn frame(&self, id: u32) -> Option<&[u8]> {
        self.pending.get(&id).map(|p| p.frame.as_slice())
    }

    /// Frames in flight plus messages waiting to enter the window.
    pub fn pending(&self) -> usize {
        self.pending.len() + self.queued()
    }

    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    pub fn queued(&self) -> usize {
        self.queues.iter().map(|queue| queue.len()).sum()
    }

    pub fn is_pending(&self, id: u32) -> bool {
        self.pending.contains_key(&id)
    }

    /// The essential backlog overflowed and was closed by the owner.
    pub fn queue_overflowed(&self) -> bool {
        self.queue_overflowed
    }

    /// A frame stayed unacknowledged past the stall limit.
    pub fn stall_overflowed(&self) -> bool {
        self.stall_overflowed
    }

    /// The essential backlog overflowed or a frame stayed unacknowledged for
    /// `stall_ms`. The session cannot keep its ordering promise: close it.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }
}

#[derive(Default)]
pub struct ReliableRx {
    next_id: u32,
    buffered: BTreeMap<u32, (u8, Vec<u8>)>,
    pub delivered: u64,
}

impl ReliableRx {
    /// Returns ready messages in order. Duplicates are dropped.
    pub fn receive(&mut self, msg_id: u32, kind: u8, body: Vec<u8>) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        if msg_id < self.next_id || msg_id >= self.next_id.wrapping_add(1024) {
            return out;
        }
        self.buffered.entry(msg_id).or_insert((kind, body));
        while let Some(message) = self.buffered.remove(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
            self.delivered += 1;
            out.push(message);
        }
        out
    }

    pub fn ack(&self) -> Option<u32> {
        if self.next_id == 0 {
            None
        } else {
            Some(self.next_id - 1)
        }
    }

    /// Frames held beyond a gap, as `(next_expected, bits)` for a selective
    /// ack. `None` when nothing is held: the cumulative ack says it all.
    pub fn sack(&self) -> Option<(u32, u64)> {
        if self.buffered.is_empty() {
            return None;
        }
        let mut bits = 0u64;
        for id in self.buffered.keys() {
            let offset = id.wrapping_sub(self.next_id);
            if (1..=64).contains(&offset) {
                bits |= 1u64 << (offset - 1);
            }
        }
        Some((self.next_id, bits))
    }
}

/// Encode the small reliable ack body.
pub fn encode_rel_ack(ack: Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(proto::KIND_REL_ACK);
    out.extend_from_slice(&ack.unwrap_or(u32::MAX).to_le_bytes());
    out
}

pub fn decode_rel_ack(body: &[u8]) -> Option<u32> {
    if body.len() != 5 || body[0] != proto::KIND_REL_ACK {
        return None;
    }
    let ack = u32::from_le_bytes(body[1..5].try_into().ok()?);
    (ack != u32::MAX).then_some(ack)
}

/// Encode a selective ack. It travels as its own `TYPE_REL_ACK` record next
/// to the cumulative one; a peer that predates it ignores the unknown body.
pub fn encode_rel_sack(next_expected: u32, bits: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.push(proto::KIND_REL_SACK);
    out.extend_from_slice(&next_expected.to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out
}

pub fn decode_rel_sack(body: &[u8]) -> Option<(u32, u64)> {
    if body.len() != 13 || body[0] != proto::KIND_REL_SACK {
        return None;
    }
    Some((
        u32::from_le_bytes(body[1..5].try_into().ok()?),
        u64::from_le_bytes(body[5..13].try_into().ok()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reliable_is_ordered_and_deduplicated() {
        let mut rx = ReliableRx::default();
        assert!(rx.receive(1, 7, b"two".to_vec()).is_empty());
        let one = rx.receive(0, 7, b"one".to_vec());
        assert_eq!(one.len(), 2);
        assert_eq!(one[0].1, b"one");
        assert_eq!(one[1].1, b"two");
        assert_eq!(rx.ack(), Some(1));
        assert!(rx.receive(1, 7, b"two".to_vec()).is_empty());
    }

    #[test]
    fn reliable_tx_retransmits_then_acks() {
        let mut tx = ReliableTx::default();
        let id = tx.enqueue(proto::KIND_EVENT, b"hi", None, 0);
        let first = tx.due(300);
        assert_eq!(first, vec![id]);
        let second = tx.due(600);
        assert_eq!(second, vec![id]);
        assert!(tx.retransmits >= 1);
        assert_eq!(tx.ack(id), 1);
        assert_eq!(tx.pending(), 0);
        assert!(tx.due(1000).is_empty());
    }

    /// Deliver every due frame to a receiver, optionally losing some, and
    /// return what the receiver delivered in order.
    fn pump(
        tx: &mut ReliableTx,
        rx: &mut ReliableRx,
        now: u64,
        lose: &mut dyn FnMut(u32) -> bool,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for id in tx.due(now) {
            let frame = Reliable::decode(tx.frame(id).unwrap()).unwrap();
            if lose(id) {
                continue;
            }
            for (_, body) in rx.receive(frame.msg_id, frame.kind, frame.body) {
                out.push(body);
            }
        }
        if let Some(ack) = rx.ack() {
            tx.ack(ack);
        }
        if let Some((next, bits)) = rx.sack() {
            tx.sack(next, bits);
        }
        out
    }

    #[test]
    fn window_bounds_flight_and_queue_keeps_order() {
        let policy = RelPolicy {
            window: 8,
            ..RelPolicy::default()
        };
        let mut tx = ReliableTx::with_policy(policy);
        let mut rx = ReliableRx::default();
        for i in 0..100u32 {
            tx.enqueue(proto::KIND_EVENT, &i.to_le_bytes(), None, 0);
        }
        assert_eq!(tx.in_flight(), 8);
        assert_eq!(tx.queued(), 92);
        let mut got = Vec::new();
        let mut now = 0;
        while got.len() < 100 {
            now += 10;
            got.extend(pump(&mut tx, &mut rx, now, &mut |_| false));
            assert!(tx.in_flight() <= 8);
        }
        let values: Vec<u32> = got
            .iter()
            .map(|b| u32::from_le_bytes(b[..4].try_into().unwrap()))
            .collect();
        assert_eq!(values, (0..100).collect::<Vec<u32>>());
        assert_eq!(tx.dropped, 0);
    }

    #[test]
    fn overload_drops_only_waiting_messages_and_never_stalls_the_receiver() {
        let policy = RelPolicy {
            window: 4,
            max_queued: [64, 16, 4],
            deadline_ms: [0, 200, 50],
            ..RelPolicy::default()
        };
        let mut tx = ReliableTx::with_policy(policy);
        let mut rx = ReliableRx::default();
        // A burst far beyond the caps, mixed classes, while the peer is slow.
        for i in 0..200u32 {
            let class = match i % 10 {
                0 => RelClass::Essential,
                1..=6 => RelClass::Gameplay,
                _ => RelClass::Cosmetic,
            };
            tx.enqueue_class(proto::KIND_EVENT, &i.to_le_bytes(), class, None, 0);
        }
        assert!(tx.stats.dropped_cap[RelClass::Gameplay.index()] > 0);
        assert!(tx.stats.dropped_cap[RelClass::Cosmetic.index()] > 0);
        assert_eq!(tx.stats.dropped_cap[RelClass::Essential.index()], 0);
        assert!(!tx.overflowed());
        let mut got = Vec::new();
        let mut now = 0;
        // Lose every seventh transmission (first sends and retransmissions).
        let mut sent = 0u32;
        let mut lose = |_id: u32| {
            sent += 1;
            sent % 7 == 3
        };
        for _ in 0..200 {
            now += 25;
            got.extend(pump(&mut tx, &mut rx, now, &mut lose));
        }
        assert_eq!(tx.pending(), 0, "everything admitted was delivered");
        // Every essential message arrived, in order, and the stream never
        // stalled on a hole: the receiver delivered all it was sent.
        let values: Vec<u32> = got
            .iter()
            .map(|b| u32::from_le_bytes(b[..4].try_into().unwrap()))
            .collect();
        let essentials: Vec<u32> = values.iter().copied().filter(|v| v % 10 == 0).collect();
        assert_eq!(
            essentials,
            (0..200).filter(|v| v % 10 == 0).collect::<Vec<u32>>()
        );
        let admitted: u64 = tx.stats.admitted.iter().sum();
        assert_eq!(admitted as usize, got.len());
        assert!(tx.stats.dropped_deadline.iter().sum::<u64>() > 0);
        assert!(
            tx.stats.sacked_skips > 0,
            "selective acks saved retransmissions"
        );
    }

    #[test]
    fn essential_overflow_and_stall_close_the_session() {
        let policy = RelPolicy {
            window: 2,
            max_queued: [3, 16, 4],
            ..RelPolicy::default()
        };
        let mut tx = ReliableTx::with_policy(policy);
        for _ in 0..6 {
            tx.enqueue(proto::KIND_WELCOME, b"w", None, 0);
        }
        assert!(tx.overflowed());
        assert_eq!(tx.dropped, 0, "essential messages are never dropped");
        let mut tx = ReliableTx::default();
        tx.enqueue(proto::KIND_EVENT, b"x", None, 0);
        let mut now = 0;
        while now < 30_000 && !tx.overflowed() {
            now += 250;
            tx.due(now);
        }
        assert!(!tx.overflowed(), "the stall limit is 30 s");
        tx.due(31_000);
        assert!(tx.overflowed());
        assert!(tx.stall_overflowed());
        assert_eq!(tx.stats.stalled, 1);
    }

    #[test]
    fn sack_roundtrip() {
        assert_eq!(
            decode_rel_sack(&encode_rel_sack(7, 0b101)),
            Some((7, 0b101))
        );
        assert_eq!(decode_rel_sack(&encode_rel_ack(Some(3))), None);
        assert_eq!(decode_rel_ack(&encode_rel_sack(7, 1)), None);
        let mut rx = ReliableRx::default();
        assert_eq!(rx.sack(), None);
        rx.receive(2, 1, vec![]);
        rx.receive(4, 1, vec![]);
        assert_eq!(rx.sack(), Some((0, 0b1010)));
    }

    /// Both ends of one direction of the channel. `lost(now)` says whether the
    /// path drops everything at that moment.
    fn deliver(frames: &[&[u8]], until_ms: u64, lost: impl Fn(u64) -> bool) -> Vec<Vec<u8>> {
        let (mut tx, mut rx) = (ReliableTx::default(), ReliableRx::default());
        for frame in frames {
            tx.enqueue(proto::KIND_EVENT, frame, None, 1_000);
        }
        let mut got = Vec::new();
        for now in (1_000..until_ms).step_by(50) {
            for id in tx.due(now) {
                if lost(now) {
                    continue;
                }
                let frame = Reliable::decode(tx.frame(id).unwrap()).unwrap();
                got.extend(rx.receive(frame.msg_id, frame.kind, frame.body));
                if let Some(ack) = rx.ack() {
                    tx.ack(ack);
                }
            }
        }
        got.into_iter().map(|(_, body)| body).collect()
    }

    /// The receiver takes messages strictly in order, so giving up on one would
    /// block every later one for the rest of the session.
    #[test]
    fn a_long_outage_does_not_end_the_reliable_channel() {
        let outage = |now: u64| now < 10_000;
        assert_eq!(
            deliver(&[b"first", b"second"], 15_000, outage),
            [b"first".to_vec(), b"second".to_vec()]
        );
    }

    #[test]
    fn a_message_nobody_confirms_marks_the_session_dead() {
        let mut tx = ReliableTx::default();
        assert!(!tx.stalled(1_000_000));
        let first = tx.enqueue(proto::KIND_EVENT, b"hi", None, 1_000);
        tx.enqueue(proto::KIND_EVENT, b"there", None, 15_000);
        // Still tried, about once a second, for the whole time.
        let tries = (1_000..21_000).step_by(50).filter(|now| tx.due(*now).contains(&first));
        assert!((20..40).contains(&tries.count()));
        assert!(!tx.stalled(21_000));
        assert!(tx.stalled(21_001));
        tx.ack(first);
        assert!(!tx.stalled(21_001));
    }

    #[test]
    fn ack_encode_roundtrip() {
        assert_eq!(decode_rel_ack(&encode_rel_ack(Some(9))), Some(9));
        assert_eq!(decode_rel_ack(&encode_rel_ack(None)), None);
    }
}
