//! Per-session congestion control and pacing for the server send path.
//!
//! Snapshots are unreliable: a newer snapshot replaces a lost one. The flow
//! controller therefore controls the snapshot rate, not retransmission. It
//! reads the peer's ACK bitmap, estimates loss and RTT, and keeps a token
//! bucket plus a small congestion window for each session.
//!
//! Loss and queueing delay lower the snapshot *rate* (`target_hz`). The window
//! only stops a runaway queue, so it never closes below what that rate needs in
//! flight for one round trip (`window_floor`). Without the floor a steady 1-5%
//! path loss pinned the window at two packets, which is one multi-fragment
//! snapshot per round trip: 60 players at 100 ms got 6 Hz at 5% loss with an
//! idle CPU.
//!
//! Loss alone does not say that a link is full: a few percent is normal on a
//! radio or long path, and sending less does not cure it. The round trip tells
//! the two apart. While it stays near the path's own minimum, loss lowers the
//! rate gently; once a queue builds, the rate drops steeply (`goal`).

use std::collections::VecDeque;

/// Keep enough sent records to cover the 32-packet ACK bitmap and a few
/// feedback intervals. At 20 Hz this is about five seconds.
const HISTORY: usize = 96;
const ACK_WINDOW: u32 = 32;
/// A packet that is not covered by the bitmap and is older than the larger of
/// this floor and four measured RTTs is treated as lost. A slow WAN link must
/// not be mistaken for congestion while its ACK is still in flight.
const LOSS_TIMEOUT_MS: u64 = 500;
const TOKEN_CAPACITY: f64 = 2.0;
const INITIAL_CWND_BYTES: f64 = 32.0 * 1200.0;
const MIN_CWND_BYTES: f64 = 2.0 * 1200.0;
const MAX_CWND_BYTES: f64 = 256.0 * 1200.0;
const MIN_RATE_FRACTION: f64 = 0.25;
/// Feedback rides on client input, so an ACK can wait one input interval
/// (100 ms at 10 Hz) and a scheduling pass after the packet arrived.
const ACK_DELAY_MS: f64 = 150.0;
/// Round trip above the path minimum that is not yet a queue: the ACK delay of
/// a 10 Hz client plus ordinary jitter.
const QUEUE_FREE_MS: f64 = 80.0;
/// A standing queue this far past the free margin stops all optional traffic.
const QUEUE_FULL_MS: f64 = 250.0;
/// Weight of one resolved packet in the loss estimate (about 50 packets of
/// memory), so one unlucky feedback does not look like congestion.
const LOSS_WEIGHT: f64 = 0.02;
/// Above this, loss is treated as congestion even without a visible queue.
const HEAVY_LOSS: f64 = 0.15;
/// Hz gained back per feedback once the path allows more.
const RECOVERY_HZ: f64 = 0.2;
/// The path minimum is the lowest RTT of the last one to two of these.
const MIN_RTT_WINDOW_MS: u64 = 10_000;

struct SentPacket {
    seq: u32,
    sent_ms: u64,
    bytes: u32,
    state: SentState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SentState {
    Pending,
    Acked,
    Lost,
}

pub struct FlowControl {
    base_hz: f64,
    target_hz: f64,
    tokens: f64,
    last_refill_ms: u64,
    loss_ewma: f64,
    rtt_ms: f64,
    /// Lowest RTT of the running and of the previous window.
    min_rtt: [f64; 2],
    min_rtt_since_ms: u64,
    cwnd_bytes: f64,
    inflight_bytes: f64,
    /// Wire bytes of one snapshot: the records sent since the last admitted
    /// snapshot, smoothed. Includes every fragment.
    snapshot_bytes: f64,
    /// Bytes sent since the last admitted snapshot.
    burst_bytes: f64,
    history: VecDeque<SentPacket>,
    resolved: u64,
    /// Snapshots held back by the token bucket (the loss-scaled rate).
    paced_rate: u64,
    /// Snapshots held back by the congestion window.
    paced_window: u64,
}

impl FlowControl {
    pub fn new(base_hz: u32, now_ms: u64) -> Self {
        let base_hz = (base_hz.max(1) as f64).min(240.0);
        Self {
            base_hz,
            target_hz: base_hz,
            // Two snapshots let a session recover after one dropped snapshot
            // without allowing a large burst after an idle period.
            tokens: TOKEN_CAPACITY,
            last_refill_ms: now_ms,
            loss_ewma: 0.0,
            rtt_ms: 50.0,
            min_rtt: [f64::INFINITY; 2],
            min_rtt_since_ms: now_ms,
            cwnd_bytes: INITIAL_CWND_BYTES,
            inflight_bytes: 0.0,
            snapshot_bytes: 0.0,
            burst_bytes: 0.0,
            history: VecDeque::with_capacity(HISTORY),
            resolved: 0,
            paced_rate: 0,
            paced_window: 0,
        }
    }

    /// True when one snapshot fits the token bucket and congestion window.
    /// A false result is a pace or congestion skip, not a send error.
    pub fn try_snapshot(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed > 0 {
            self.tokens =
                (self.tokens + elapsed as f64 / 1000.0 * self.target_hz).min(TOKEN_CAPACITY);
            self.last_refill_ms = now_ms;
        }
        if self.tokens < 1.0 {
            self.paced_rate += 1;
            return false;
        }
        if self.inflight_bytes + 1200.0 > self.cwnd_bytes.max(self.window_floor()) {
            self.paced_window += 1;
            return false;
        }
        self.tokens -= 1.0;
        if self.burst_bytes > 0.0 {
            self.snapshot_bytes = if self.snapshot_bytes == 0.0 {
                self.burst_bytes
            } else {
                self.snapshot_bytes * 0.9 + self.burst_bytes * 0.1
            };
            self.burst_bytes = 0.0;
        }
        true
    }

    /// Bytes the current target rate keeps in flight on a healthy path: one
    /// round trip plus the ACK delay, the lost packets still waiting for their
    /// loss timeout, and two snapshots of slack. `target_hz` already falls with
    /// loss, so a really congested path still gets less traffic.
    fn window_floor(&self) -> f64 {
        // A round trip above the path minimum is queueing. A larger window
        // would only make that queue longer.
        let rtt = self.rtt_ms.min(self.path_rtt_ms() + QUEUE_FREE_MS);
        let lost_wait = self.loss_ewma * (rtt * 4.0).max(LOSS_TIMEOUT_MS as f64);
        let outstanding_ms = rtt + ACK_DELAY_MS + lost_wait;
        let snapshots = self.target_hz * outstanding_ms / 1000.0 + 2.0;
        (self.snapshot_bytes * snapshots).clamp(MIN_CWND_BYTES, MAX_CWND_BYTES)
    }

    /// Record one encrypted datagram that was put on the wire.
    pub fn on_sent(&mut self, seq: u32, bytes: usize, now_ms: u64) {
        while self.history.len() >= HISTORY {
            if let Some(old) = self.history.pop_front() {
                self.resolve(old);
            }
        }
        self.history.push_back(SentPacket {
            seq,
            sent_ms: now_ms,
            bytes: bytes as u32,
            state: SentState::Pending,
        });
        self.inflight_bytes += bytes as f64;
        self.burst_bytes += bytes as f64;
    }

    /// Read the peer's ACK bitmap. `ack == u32::MAX` means the peer has not
    /// received any server packet yet.
    pub fn on_feedback(&mut self, ack: u32, ack_bits: u32, now_ms: u64) {
        if ack == u32::MAX {
            return;
        }
        let mut lost_now = 0u64;
        let mut acked_now = 0u64;
        let mut rtt_sample = None;
        let loss_timeout = LOSS_TIMEOUT_MS.max((self.rtt_ms * 4.0) as u64);
        for packet in self.history.iter_mut() {
            if packet.state != SentState::Pending {
                continue;
            }
            let age = ack.wrapping_sub(packet.seq);
            if age > 1_000_000 {
                continue;
            }
            if age == 0 {
                packet.state = SentState::Acked;
                acked_now += 1;
                rtt_sample = Some(now_ms.saturating_sub(packet.sent_ms) as f64);
            } else if age < ACK_WINDOW {
                let bit = age - 1;
                if ack_bits & (1u32 << bit) != 0 {
                    packet.state = SentState::Acked;
                    acked_now += 1;
                } else if now_ms.saturating_sub(packet.sent_ms) >= loss_timeout {
                    packet.state = SentState::Lost;
                    lost_now += 1;
                }
            } else {
                packet.state = SentState::Lost;
                lost_now += 1;
            }
            if packet.state != SentState::Pending {
                self.inflight_bytes -= packet.bytes as f64;
            }
        }
        if let Some(sample) = rtt_sample {
            self.rtt_ms = if self.resolved == 0 {
                sample
            } else {
                self.rtt_ms * 0.8 + sample * 0.2
            };
            if now_ms.saturating_sub(self.min_rtt_since_ms) >= MIN_RTT_WINDOW_MS {
                self.min_rtt = [f64::INFINITY, self.min_rtt[0]];
                self.min_rtt_since_ms = now_ms;
            }
            self.min_rtt[0] = self.min_rtt[0].min(sample);
        }
        let total = acked_now + lost_now;
        if total == 0 {
            return;
        }
        self.resolved += total;
        let sample = lost_now as f64 / total as f64;
        let weight = (total as f64 * LOSS_WEIGHT).min(0.2);
        self.loss_ewma = self.loss_ewma * (1.0 - weight) + sample * weight;
        // Down at once, up slowly: jumping straight back to the full rate
        // after one clean feedback would refill the queue.
        let goal = self.base_hz * self.goal();
        self.target_hz = goal.min(self.target_hz + RECOVERY_HZ);
        if goal < self.base_hz * 0.99 {
            self.cwnd_bytes = (self.cwnd_bytes * 0.85).max(MIN_CWND_BYTES);
        } else {
            self.cwnd_bytes = (self.cwnd_bytes + 600.0).min(MAX_CWND_BYTES);
        }
        while self
            .history
            .front()
            .is_some_and(|packet| packet.state != SentState::Pending)
        {
            self.history.pop_front();
        }
    }

    fn resolve(&mut self, packet: SentPacket) {
        if packet.state != SentState::Pending {
            return;
        }
        self.inflight_bytes -= packet.bytes as f64;
        self.resolved += 1;
        self.loss_ewma = self.loss_ewma * (1.0 - LOSS_WEIGHT) + LOSS_WEIGHT;
    }

    /// The path's own round trip, without queueing.
    fn path_rtt_ms(&self) -> f64 {
        let min = self.min_rtt[0].min(self.min_rtt[1]);
        if min.is_finite() {
            min
        } else {
            self.rtt_ms
        }
    }

    /// Share of the base rate this path can carry right now.
    fn goal(&self) -> f64 {
        let loss = self.loss_ewma;
        let mut goal = 1.0 - 2.0 * loss - 6.0 * (loss - HEAVY_LOSS).max(0.0);
        let queue = self.rtt_ms - self.path_rtt_ms() - QUEUE_FREE_MS;
        if queue > 0.0 {
            goal -= 6.0 * loss + queue / QUEUE_FULL_MS;
        }
        goal.clamp(MIN_RATE_FRACTION, 1.0)
    }

    pub fn target_hz(&self) -> f64 {
        self.target_hz
    }

    pub fn loss_pct(&self) -> f64 {
        self.loss_ewma * 100.0
    }

    pub fn rtt_ms(&self) -> f64 {
        self.rtt_ms
    }

    /// The window in force: the loss-driven window or its floor.
    pub fn cwnd_bytes(&self) -> f64 {
        self.cwnd_bytes.max(self.window_floor())
    }

    pub fn paced(&self) -> u64 {
        self.paced_rate + self.paced_window
    }

    /// Snapshots held back by the rate and by the window, for diagnosis.
    pub fn paced_split(&self) -> (u64, u64) {
        (self.paced_rate, self.paced_window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One session over a simulated path: random loss, a fixed round trip and
    /// an optional drop-tail bottleneck. Returns (snapshots sent per second,
    /// snapshots that arrived whole per second, datagram loss, last RTT).
    fn path(
        snapshot: usize,
        rtt: u64,
        loss: f64,
        link_kbps: f64,
        queue_ms: f64,
    ) -> (f64, f64, f64, f64) {
        let mut random = 0x2545_f491_4f6c_dd1du64;
        let mut chance = move || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) as f64 / (1u64 << 53) as f64
        };
        let mut flow = FlowControl::new(20, 0);
        let (mut seq, mut sent, mut whole, mut dropped) = (0u32, 0u32, 0u32, 0u32);
        let mut link_free = 0.0f64;
        let mut down: Vec<(f64, u32)> = Vec::new();
        let mut up: VecDeque<(u64, u32, u32)> = VecDeque::new();
        let (mut highest, mut seen) = (u32::MAX, std::collections::HashSet::new());
        const WARMUP: u64 = 10_000;
        const END: u64 = 70_000;
        for now in 0..END {
            down.retain(|(at, seq)| {
                if *at > now as f64 {
                    return true;
                }
                seen.insert(*seq);
                if highest == u32::MAX || *seq > highest {
                    highest = *seq;
                }
                false
            });
            // The client's input carries the ACK, 20 times a second.
            if now % 50 == 7 && highest != u32::MAX && chance() >= loss {
                let bits = (0..32).fold(0, |bits, i| {
                    let got = highest > i && seen.contains(&(highest - 1 - i));
                    bits | (got as u32) << i
                });
                up.push_back((now + rtt / 2, highest, bits));
            }
            while up.front().is_some_and(|(at, ..)| *at <= now) {
                let (_, ack, bits) = up.pop_front().unwrap();
                flow.on_feedback(ack, bits, now);
            }
            if now % 50 == 0 && flow.try_snapshot(now) {
                let mut complete = true;
                let mut left = snapshot;
                while left > 0 {
                    let bytes = left.min(1163) + 37;
                    left -= left.min(1163);
                    flow.on_sent(seq, bytes, now);
                    let start = link_free.max(now as f64);
                    if chance() < loss || start - now as f64 > queue_ms {
                        complete = false;
                        dropped += (now >= WARMUP) as u32;
                    } else {
                        link_free = start + (bytes + 28) as f64 * 8.0 / link_kbps;
                        down.push((link_free + rtt as f64 / 2.0, seq));
                    }
                    seq += 1;
                }
                sent += (now >= WARMUP) as u32;
                whole += (now >= WARMUP && complete) as u32;
            }
        }
        let seconds = (END - WARMUP) as f64 / 1000.0;
        let datagrams = sent * snapshot.div_ceil(1163) as u32;
        (
            sent as f64 / seconds,
            whole as f64 / seconds,
            dropped as f64 / datagrams.max(1) as f64,
            flow.rtt_ms(),
        )
    }

    #[test]
    #[ignore = "prints the tuning table"]
    fn table() {
        for bytes in [1_500, 3_400] {
            for (rtt, loss) in [
                (100, 0.0),
                (100, 0.01),
                (100, 0.02),
                (100, 0.05),
                (150, 0.05),
                (250, 0.02),
                (100, 0.10),
            ] {
                let (sent, whole, lost, last) = path(bytes, rtt, loss, 1e6, 1e9);
                println!("random {bytes} B rtt {rtt} loss {loss:.2}: sent {sent:.1} whole {whole:.1} Hz lost {lost:.3} rtt {last:.0}");
            }
            for load in [0.5, 0.8, 1.3, 2.0, 3.0] {
                for queue in [100.0, 200.0, 500.0, 3_000.0] {
                    let link =
                        (bytes + 65 * bytes.div_ceil(1163)) as f64 * 8.0 * 20.0 / 1000.0 / load;
                    let (sent, whole, lost, last) = path(bytes, 60, 0.0, link, queue);
                    println!("full {bytes} B load {load} queue {queue}: sent {sent:.1} (fair {:.1}) whole {whole:.1} Hz lost {lost:.3} rtt {last:.0}", (20.0 / load).min(20.0));
                }
            }
        }
    }

    #[test]
    fn random_path_loss_does_not_throttle_a_multi_packet_snapshot() {
        const FAST: f64 = 1e6;
        for (bytes, rtt, loss, floor) in [
            (1_500, 100, 0.01, 18.5),
            (1_500, 150, 0.05, 15.0),
            (3_400, 100, 0.01, 18.0),
            (3_400, 100, 0.05, 13.0),
            (1_500, 250, 0.02, 17.0),
        ] {
            let (_, whole, _, _) = path(bytes, rtt, loss, FAST, 1e9);
            assert!(whole >= floor, "{bytes} B, {rtt} ms, {loss}: {whole:.1} Hz");
        }
        let (sent, whole, _, _) = path(3_400, 100, 0.0, FAST, 1e9);
        assert!(sent >= 19.9 && whole >= 19.9);
    }

    #[test]
    fn a_full_link_is_not_flooded() {
        // 3,400 B at 20 Hz needs about 570 kbit/s.
        // The queue holds at least one whole snapshot; a shallower one drops
        // the tail of every burst at any rate.
        for (link, queue) in [(300.0, 100.0), (300.0, 200.0), (200.0, 200.0)] {
            let (sent, _, lost, _) = path(3_400, 60, 0.0, link, queue);
            assert!(
                lost < 0.16,
                "{link} kbit/s, {queue} ms queue: {lost:.2} lost at {sent:.1} Hz"
            );
            assert!(sent >= 5.0);
        }
        // A deep buffer shows no loss; the rising round trip must do.
        let (sent, _, _, rtt) = path(3_400, 60, 0.0, 300.0, 3_000.0);
        assert!(rtt < 450.0, "queue grew to {rtt:.0} ms at {sent:.1} Hz");
    }

    #[test]
    fn base_rate_allows_one_snapshot_per_interval() {
        let mut flow = FlowControl::new(20, 0);
        assert!(flow.try_snapshot(0));
        assert!(flow.try_snapshot(50));
        assert!(flow.try_snapshot(100));
        assert_eq!(flow.target_hz(), 20.0);
    }

    #[test]
    fn loss_reduces_rate_and_clean_feedback_recovers() {
        let mut flow = FlowControl::new(20, 0);
        for seq in 0..40 {
            flow.on_sent(seq, 400, seq as u64 * 50);
        }
        // The highest packet is acked, but none of the previous 32 are.
        // The older packets are outside the bitmap and must count as lost.
        flow.on_feedback(39, 0, 2500);
        assert!(flow.loss_pct() > 0.0);
        assert!(flow.target_hz() < 20.0);
        let reduced = flow.target_hz();

        // 40 rounds of new, fully acknowledged packets must recover the rate.
        for round in 0..40u32 {
            let base = 3000 + round as u64 * 100;
            for offset in 0..4u32 {
                flow.on_sent(100 + round * 4 + offset, 400, base + offset as u64 * 10);
            }
            flow.on_feedback(103 + round * 4, u32::MAX, base + 100);
        }
        assert!(flow.target_hz() > reduced);
        assert!(flow.loss_pct() < 1.0);
    }

    #[test]
    fn initial_max_ack_is_ignored() {
        let mut flow = FlowControl::new(20, 0);
        flow.on_sent(0, 400, 0);
        flow.on_feedback(u32::MAX, 0, 50);
        assert_eq!(flow.target_hz(), 20.0);
        assert_eq!(flow.loss_pct(), 0.0);
    }

    #[test]
    fn congestion_window_blocks_a_large_send() {
        let mut flow = FlowControl::new(20, 0);
        flow.on_sent(0, 50_000, 0);
        assert!(!flow.try_snapshot(0));
        assert_eq!(flow.paced(), 1);
    }

    #[test]
    fn pacer_skips_when_the_bucket_is_empty() {
        let mut flow = FlowControl::new(20, 0);
        assert!(flow.try_snapshot(0));
        assert!(flow.try_snapshot(1));
        assert!(!flow.try_snapshot(2));
        assert_eq!(flow.paced(), 1);
    }
}
