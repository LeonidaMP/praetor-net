//! What travels inside one pnet record (the ChaCha20-Poly1305 plaintext): frames.
//!
//! ```text
//! 0x01 UNREL       lane u8, len u16, data                         a whole unreliable message
//! 0x02 UNREL_FRAG  lane u8, msg u32, idx u8, cnt u8, len u16, data  one piece of a larger one
//! 0x03 REL         seg u32, flags u8 (1 first, 2 last), lane u8, len u16, data
//! 0x04 ACK         next u32 (first reliable segment not yet held), delay u16 (how long the
//!                  receiver held this ACK, x32 us), n u8, mask[n] (bit i: segment next+1+i is
//!                  held, out of order)
//! 0x05 PING        t u64 (sender's microseconds)   0x06 PONG  t u64 (echoed)
//! 0x07 CLOSE       reason i32, len u8, text
//! ```
//!
//! Reliable messages are one ordered stream of segments (every lane shares it: GNS orders
//! reliable messages per lane, one stream is a stricter order). A segment is retransmitted on
//! its own timeout (RFC 6298 RTO) or at once when an ACK's mask shows later segments arrived
//! and it did not. Unreliable messages are never retransmitted; one too large for a datagram
//! goes in up to 255 pieces and is dropped if a piece is lost.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use pnet_core::packet::MAX_PLAIN;

pub const F_UNREL: u8 = 0x01;
pub const F_UNREL_FRAG: u8 = 0x02;
pub const F_REL: u8 = 0x03;
pub const F_ACK: u8 = 0x04;
pub const F_PING: u8 = 0x05;
pub const F_PONG: u8 = 0x06;
pub const F_CLOSE: u8 = 0x07;

pub const UNREL_HDR: usize = 4;
pub const FRAG_HDR: usize = 10;
pub const REL_HDR: usize = 9;
pub const MAX_UNREL_PAYLOAD: usize = MAX_PLAIN - UNREL_HDR;
pub const MAX_FRAG_PAYLOAD: usize = MAX_PLAIN - FRAG_HDR;
pub const MAX_SEG_PAYLOAD: usize = MAX_PLAIN - REL_HDR;
pub const MAX_FRAGS: usize = 255;
pub const SACK_BYTES: usize = 32;
/// The receiver keeps out-of-order reliable segments this far ahead of the one it waits for.
pub const RX_WINDOW: u32 = 16_384;
/// At most this many reliable segments are in flight (sent, not acknowledged).
pub const TX_WINDOW: usize = 4096;

/// The unit of an ACK's delay field (as GNS packs its ack delays).
pub const ACK_DELAY_UNIT_US: u64 = 32;
/// The largest ACK frame: kind, next, delay, n, mask.
pub const ACK_MAX: usize = 8 + SACK_BYTES;

pub const FLAG_FIRST: u8 = 1;
pub const FLAG_LAST: u8 = 2;

pub fn unrel_frame(lane: u16, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(UNREL_HDR + data.len());
    f.push(F_UNREL);
    f.push(lane as u8);
    f.extend_from_slice(&(data.len() as u16).to_le_bytes());
    f.extend_from_slice(data);
    f
}

pub fn frag_frames(lane: u16, msg: u32, data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let cnt = data.len().div_ceil(MAX_FRAG_PAYLOAD);
    if cnt == 0 || cnt > MAX_FRAGS {
        return None;
    }
    let mut out = Vec::with_capacity(cnt);
    for (idx, chunk) in data.chunks(MAX_FRAG_PAYLOAD).enumerate() {
        let mut f = Vec::with_capacity(FRAG_HDR + chunk.len());
        f.push(F_UNREL_FRAG);
        f.push(lane as u8);
        f.extend_from_slice(&msg.to_le_bytes());
        f.push(idx as u8);
        f.push(cnt as u8);
        f.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        f.extend_from_slice(chunk);
        out.push(f);
    }
    Some(out)
}

pub fn ping_frame(kind: u8, t: u64) -> Vec<u8> {
    let mut f = Vec::with_capacity(9);
    f.push(kind);
    f.extend_from_slice(&t.to_le_bytes());
    f
}

pub fn close_frame(reason: i32, text: &str) -> Vec<u8> {
    let t = text.as_bytes();
    let n = t.len().min(120);
    let mut f = Vec::with_capacity(6 + n);
    f.push(F_CLOSE);
    f.extend_from_slice(&reason.to_le_bytes());
    f.push(n as u8);
    f.extend_from_slice(&t[..n]);
    f
}

/// One decoded frame, borrowing the record's plaintext.
#[derive(Debug)]
pub enum Frame<'a> {
    Unrel {
        lane: u16,
        data: &'a [u8],
    },
    Frag {
        lane: u16,
        msg: u32,
        idx: u8,
        cnt: u8,
        data: &'a [u8],
    },
    Rel {
        seg: u32,
        flags: u8,
        lane: u16,
        data: &'a [u8],
    },
    Ack {
        next: u32,
        delay_us: u64,
        mask: &'a [u8],
    },
    Ping(u64),
    Pong(u64),
    Close {
        reason: i32,
        text: &'a [u8],
    },
}

/// Split a record's plaintext into frames. `None` on any malformed frame (the whole record
/// is then dropped and counted).
pub fn parse(mut p: &[u8]) -> Option<Vec<Frame<'_>>> {
    let mut out = Vec::new();
    let u16le = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]) as usize;
    let u32le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    while !p.is_empty() {
        match p[0] {
            F_UNREL => {
                if p.len() < UNREL_HDR {
                    return None;
                }
                let n = u16le(&p[2..4]);
                if p.len() < UNREL_HDR + n {
                    return None;
                }
                out.push(Frame::Unrel {
                    lane: p[1] as u16,
                    data: &p[UNREL_HDR..UNREL_HDR + n],
                });
                p = &p[UNREL_HDR + n..];
            }
            F_UNREL_FRAG => {
                if p.len() < FRAG_HDR {
                    return None;
                }
                let n = u16le(&p[8..10]);
                if p.len() < FRAG_HDR + n || p[7] == 0 || p[6] >= p[7] {
                    return None;
                }
                out.push(Frame::Frag {
                    lane: p[1] as u16,
                    msg: u32le(&p[2..6]),
                    idx: p[6],
                    cnt: p[7],
                    data: &p[FRAG_HDR..FRAG_HDR + n],
                });
                p = &p[FRAG_HDR + n..];
            }
            F_REL => {
                if p.len() < REL_HDR {
                    return None;
                }
                let n = u16le(&p[7..9]);
                if p.len() < REL_HDR + n {
                    return None;
                }
                out.push(Frame::Rel {
                    seg: u32le(&p[1..5]),
                    flags: p[5],
                    lane: p[6] as u16,
                    data: &p[REL_HDR..REL_HDR + n],
                });
                p = &p[REL_HDR + n..];
            }
            F_ACK => {
                if p.len() < 8 {
                    return None;
                }
                let n = p[7] as usize;
                if n > SACK_BYTES || p.len() < 8 + n {
                    return None;
                }
                let delay_us = u16le(&p[5..7]) as u64 * ACK_DELAY_UNIT_US;
                out.push(Frame::Ack {
                    next: u32le(&p[1..5]),
                    delay_us,
                    mask: &p[8..8 + n],
                });
                p = &p[8 + n..];
            }
            F_PING | F_PONG => {
                if p.len() < 9 {
                    return None;
                }
                let t = u64::from_le_bytes(p[1..9].try_into().ok()?);
                out.push(if p[0] == F_PING {
                    Frame::Ping(t)
                } else {
                    Frame::Pong(t)
                });
                p = &p[9..];
            }
            F_CLOSE => {
                if p.len() < 6 {
                    return None;
                }
                let n = p[5] as usize;
                if p.len() < 6 + n {
                    return None;
                }
                out.push(Frame::Close {
                    reason: i32::from_le_bytes(p[1..5].try_into().ok()?),
                    text: &p[6..6 + n],
                });
                p = &p[6 + n..];
            }
            _ => return None,
        }
    }
    Some(out)
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub struct Seg {
    pub id: u32,
    pub frame: Vec<u8>,
    pub lane: u16,
    pub payload: usize,
    pub first_sent: Option<Instant>,
    pub last_sent: Option<Instant>,
    pub sends: u32,
    pub sacked: bool,
    /// The connection-wide enqueue order (reliable and unreliable share it), so a lane sends
    /// its messages in the order they were queued, whatever their reliability.
    pub enq: u64,
}

/// The reliable sender: every segment from the oldest unacknowledged one on.
///
/// Loss detection is RACK-like (RFC 8985): a segment is lost once a segment sent after it
/// (later in time, or at the same instant and later in order) has been acknowledged and a
/// smoothed RTT plus a reordering allowance has passed since it was sent. The RTO (RFC 6298,
/// 200 ms .. 2 s, exponential backoff) covers the tail.
pub struct RelTx {
    next_id: u32,
    pub segs: VecDeque<Seg>,
    /// Index of the first segment never sent (= the number in flight).
    unsent: usize,
    pub unsent_bytes: usize,
    pub unacked_bytes: usize,
    /// The same two per lane (the real-time status asks for them on every admission check).
    lane_unsent: Vec<usize>,
    lane_unacked: Vec<usize>,
    pub srtt_us: f64,
    pub rttvar_us: f64,
    pub rto: Duration,
    pub have_rtt: bool,
    pub retransmits: u64,
    pub fast_retransmits: u64,
    pub acked_segments: u64,
    /// The consecutive timeouts of the oldest segment, for the exponential backoff.
    backoff: u32,
    /// The latest (send time, id) among the segments acknowledged so far.
    rack: Option<(Instant, u32)>,
    /// When the next retransmission can be due (None: scan on the next call).
    next_scan: Option<Instant>,
    /// Resume point of a scan interrupted by a retransmission at the same instant.
    scan_at: Option<Instant>,
    scan_pos: usize,
}

impl Default for RelTx {
    fn default() -> Self {
        RelTx {
            next_id: 0,
            segs: VecDeque::new(),
            unsent: 0,
            unsent_bytes: 0,
            unacked_bytes: 0,
            lane_unsent: Vec::new(),
            lane_unacked: Vec::new(),
            srtt_us: 0.0,
            rttvar_us: 0.0,
            rto: Duration::from_millis(300),
            have_rtt: false,
            retransmits: 0,
            fast_retransmits: 0,
            acked_segments: 0,
            backoff: 0,
            rack: None,
            next_scan: None,
            scan_at: None,
            scan_pos: 0,
        }
    }
}

/// The retransmission timeout's floor (TCP's own on Linux). It covers the receiver's delayed ACK
/// (10 ms) with room for a busy machine: a timeout that fires before the ACK could arrive only
/// adds load -- on a loaded 32-thread laptop, 100 ms let join waves of 512 players set off
/// retransmission storms (pnet-gns 0.1.0, 2026-12-12).
pub const MIN_RTO: Duration = Duration::from_millis(200);
/// The longest a receiver holds an ACK (engine::ACK_DELAY), added to every timeout.
pub const PEER_ACK_DELAY_US: f64 = 10_000.0;
pub const MAX_RTO: Duration = Duration::from_millis(2000);

impl RelTx {
    /// Queue one reliable message (split into segments). Returns the segments added.
    pub fn push(&mut self, lane: u16, data: &[u8]) -> usize {
        self.push_enq(lane, data, 0)
    }

    /// Queue one reliable message with its enqueue order.
    pub fn push_enq(&mut self, lane: u16, data: &[u8], enq: u64) -> usize {
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(MAX_SEG_PAYLOAD).collect()
        };
        let n = chunks.len();
        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut flags = 0u8;
            if i == 0 {
                flags |= FLAG_FIRST;
            }
            if i + 1 == n {
                flags |= FLAG_LAST;
            }
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let mut f = Vec::with_capacity(REL_HDR + chunk.len());
            f.push(F_REL);
            f.extend_from_slice(&id.to_le_bytes());
            f.push(flags);
            f.push(lane as u8);
            f.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            f.extend_from_slice(chunk);
            self.unsent_bytes += chunk.len();
            let l = lane as usize;
            if self.lane_unsent.len() <= l {
                self.lane_unsent.resize(l + 1, 0);
                self.lane_unacked.resize(l + 1, 0);
            }
            self.lane_unsent[l] += chunk.len();
            self.segs.push_back(Seg {
                id,
                frame: f,
                lane,
                payload: chunk.len(),
                first_sent: None,
                last_sent: None,
                sends: 0,
                sacked: false,
                enq,
            });
        }
        n
    }

    pub fn inflight(&self) -> usize {
        self.unsent
    }

    pub fn has_unsent(&self) -> bool {
        self.unsent < self.segs.len()
    }

    /// Whether take_retransmit may have something to send now. Cheap, and it can be a false
    /// alarm (a scan that finds nothing due); never a miss.
    pub fn retransmit_maybe_due(&self, now: Instant) -> bool {
        self.unsent > 0 && self.next_scan.map(|t| now >= t).unwrap_or(true)
    }

    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    /// The oldest segment not yet acknowledged and how long ago it was first sent.
    pub fn oldest_age(&self, now: Instant) -> Option<Duration> {
        self.segs
            .front()
            .and_then(|s| s.first_sent)
            .map(|t| now.saturating_duration_since(t))
    }

    pub fn max_sends(&self) -> u32 {
        self.segs
            .iter()
            .take(self.unsent)
            .map(|s| s.sends)
            .max()
            .unwrap_or(0)
    }

    /// The reordering allowance on top of the smoothed RTT before a hole counts as lost.
    fn reo_wait(&self) -> Duration {
        Duration::from_micros((self.srtt_us * 1.25) as u64 + 2_000)
    }

    /// The next frame to put on the wire, if any: a retransmission that is due (a hole the
    /// acks show as lost, or a timeout) first, else a new segment while fewer than TX_WINDOW
    /// are in flight. `budget` is the bytes the pacer allows now; nothing larger is returned.
    pub fn take(&mut self, now: Instant, budget: usize) -> Option<(Vec<u8>, u16, bool)> {
        if let Some((f, lane)) = self.take_retransmit(now, budget) {
            return Some((f, lane, true));
        }
        match self.next_new() {
            Some((_, _, len)) if len <= budget => {
                let (f, lane) = self.take_new(now);
                Some((f, lane, false))
            }
            _ => None,
        }
    }

    /// A retransmission that is due now (a hole the acks show as lost, or the oldest segment's
    /// timeout), if one fits in `budget`.
    pub fn take_retransmit(&mut self, now: Instant, budget: usize) -> Option<(Vec<u8>, u16)> {
        if self.unsent > 0 && self.next_scan.map(|t| now >= t).unwrap_or(true) {
            let rto = self.current_rto();
            let reo = self.reo_wait();
            let rack = self.rack;
            let from = if self.scan_at == Some(now) {
                self.scan_pos.min(self.unsent)
            } else {
                0
            };
            let mut next_scan: Option<Instant> = None;
            // Only the oldest unacknowledged segment runs the retransmission timer (RFC 6298):
            // when it fires, that one segment goes again and the timer backs off; the acks it
            // brings back mark the rest lost through RACK. Retransmitting every timed-out
            // segment at once would flood a path that is already losing packets.
            let mut first_seen = from > 0;
            for i in from..self.unsent {
                let s = &mut self.segs[i];
                if s.sacked {
                    continue;
                }
                let is_first = !first_seen;
                first_seen = true;
                let Some(last) = s.last_sent else { continue };
                let lost = match rack {
                    Some((t, id)) => last < t || (last == t && seq_lt(s.id, id)),
                    None => false,
                };
                let due_rto = if is_first { Some(last + rto) } else { None };
                let due_rack = if lost { Some(last + reo) } else { None };
                let due = match (due_rto, due_rack) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => continue,
                };
                if now >= due {
                    if s.frame.len() > budget {
                        next_scan = Some(now);
                        break;
                    }
                    let fast = due_rack.map(|t| now >= t).unwrap_or(false);
                    if fast {
                        self.fast_retransmits += 1;
                    } else {
                        self.backoff = (self.backoff + 1).min(6);
                    }
                    s.last_sent = Some(now);
                    s.sends += 1;
                    self.retransmits += 1;
                    let out = (s.frame.clone(), s.lane);
                    self.next_scan = Some(now);
                    self.scan_at = Some(now);
                    self.scan_pos = i + 1;
                    return Some(out);
                }
                next_scan = Some(next_scan.map_or(due, |n: Instant| n.min(due)));
            }
            self.next_scan = next_scan;
            self.scan_at = None;
        }
        None
    }

    /// The next never-sent segment, if the window allows one: (lane, enqueue order, frame size).
    pub fn next_new(&self) -> Option<(u16, u64, usize)> {
        if self.unsent < self.segs.len() && self.unsent < TX_WINDOW {
            let s = &self.segs[self.unsent];
            Some((s.lane, s.enq, s.frame.len()))
        } else {
            None
        }
    }

    /// Send the segment next_new() named.
    pub fn take_new(&mut self, now: Instant) -> (Vec<u8>, u16) {
        let rto = self.current_rto();
        let s = &mut self.segs[self.unsent];
        s.first_sent = Some(now);
        s.last_sent = Some(now);
        s.sends = 1;
        let out = (s.frame.clone(), s.lane);
        let payload = s.payload;
        let l = s.lane as usize;
        self.unsent += 1;
        self.unsent_bytes -= payload;
        self.unacked_bytes += payload;
        self.lane_unsent[l] -= payload;
        self.lane_unacked[l] += payload;
        let due = now + rto;
        if self.scan_at != Some(now) {
            self.next_scan = Some(self.next_scan.map_or(due, |t| t.min(due)));
        }
        out
    }

    /// The effective retransmission timeout, with the backoff of repeated timeouts.
    pub fn current_rto(&self) -> Duration {
        (self.rto * (1u32 << self.backoff)).min(MAX_RTO)
    }

    fn rtt_sample(&mut self, sample_us: f64) {
        if !self.have_rtt {
            self.srtt_us = sample_us;
            self.rttvar_us = sample_us / 2.0;
            self.have_rtt = true;
        } else {
            self.rttvar_us = 0.75 * self.rttvar_us + 0.25 * (self.srtt_us - sample_us).abs();
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * sample_us;
        }
        let rto = Duration::from_micros(
            (self.srtt_us + (4.0 * self.rttvar_us).max(10_000.0) + PEER_ACK_DELAY_US) as u64,
        );
        self.rto = rto.clamp(MIN_RTO, MAX_RTO);
    }

    /// An RTT sample from a ping/pong.
    pub fn ping_sample(&mut self, sample_us: f64) {
        self.rtt_sample(sample_us);
    }

    fn note_delivered(rack: &mut Option<(Instant, u32)>, s: &Seg) {
        if let Some(t) = s.last_sent {
            let newer = match *rack {
                None => true,
                Some((rt, rid)) => t > rt || (t == rt && seq_lt(rid, s.id)),
            };
            if newer {
                *rack = Some((t, s.id));
            }
        }
    }

    /// Apply an ACK. Returns how many segments it newly acknowledged.
    pub fn on_ack(&mut self, next: u32, mask: &[u8], delay_us: u64, now: Instant) -> usize {
        let mut done = 0usize;
        let mut sample = None;
        let mut rack = self.rack;
        while let Some(front) = self.segs.front() {
            if !seq_lt(front.id, next) {
                break;
            }
            if self.unsent == 0 {
                // An ack for something never sent: a confused or malicious peer. Stop here.
                break;
            }
            let s = self.segs.pop_front().unwrap();
            self.unsent -= 1;
            self.unacked_bytes = self.unacked_bytes.saturating_sub(s.payload);
            if let Some(u) = self.lane_unacked.get_mut(s.lane as usize) {
                *u = u.saturating_sub(s.payload);
            }
            if s.sends == 1 && !s.sacked {
                if let Some(t) = s.first_sent {
                    sample = Some(now.saturating_duration_since(t).as_micros() as f64);
                }
            }
            if !s.sacked {
                Self::note_delivered(&mut rack, &s);
            }
            done += 1;
        }
        if done > 0 {
            self.backoff = 0;
            self.acked_segments += done as u64;
            self.scan_at = None;
            self.next_scan = None;
        }
        // Selective: segments next+1+i held by the receiver
        for s in self.segs.iter_mut().take(self.unsent) {
            let d = s.id.wrapping_sub(next);
            if d == 0 || d as usize > mask.len() * 8 {
                continue;
            }
            let bit = (d - 1) as usize;
            if mask[bit / 8] & (1 << (bit % 8)) != 0 && !s.sacked {
                s.sacked = true;
                if s.sends == 1 {
                    if let Some(t) = s.first_sent {
                        sample = Some(now.saturating_duration_since(t).as_micros() as f64);
                    }
                }
                Self::note_delivered(&mut rack, s);
                self.next_scan = None;
                self.scan_at = None;
            }
        }
        self.rack = rack;
        if let Some(sample) = sample {
            // The receiver says how long it held this ACK: that is not path time.
            let d = delay_us as f64;
            let sample = if sample > d + 200.0 {
                sample - d
            } else {
                sample
            };
            self.rtt_sample(sample);
        }
        done
    }

    /// Unsent / unacked reliable bytes of one lane (for the per-lane status).
    pub fn lane_bytes(&self, lane: u16) -> (usize, usize) {
        let l = lane as usize;
        (
            self.lane_unsent.get(l).copied().unwrap_or(0),
            self.lane_unacked.get(l).copied().unwrap_or(0),
        )
    }

    /// lane_bytes by scanning every segment (the tests check the counters against it).
    pub fn lane_bytes_scan(&self, lane: u16) -> (usize, usize) {
        let mut unsent = 0;
        let mut unacked = 0;
        for (i, s) in self.segs.iter().enumerate() {
            if s.lane != lane {
                continue;
            }
            if i < self.unsent {
                unacked += s.payload;
            } else {
                unsent += s.payload;
            }
        }
        (unsent, unacked)
    }
}

/// The reliable receiver: segments in order, messages reassembled.
#[derive(Default)]
pub struct RelRx {
    next: u32,
    ooo: BTreeMap<u32, (u8, u16, Vec<u8>)>,
    asm: Vec<u8>,
    asm_lane: u16,
    asm_active: bool,
    pub need_ack: bool,
    /// An ACK should go at once: a gap, a duplicate (our ACK was lost), or a hole just filled.
    pub urgent: bool,
    /// Segments taken since the last ACK.
    pub since_ack: u32,
    last_arrival: Option<Instant>,
    pub duplicates: u64,
    pub out_of_window: u64,
    pub malformed: u64,
}

impl RelRx {
    /// Take one segment. Complete messages come back in order as (lane, bytes).
    pub fn insert(
        &mut self,
        seg: u32,
        flags: u8,
        lane: u16,
        data: &[u8],
        out: &mut Vec<(u16, Vec<u8>)>,
        now: Instant,
    ) {
        self.need_ack = true;
        self.since_ack += 1;
        self.last_arrival = Some(now);
        if seq_lt(seg, self.next) {
            self.duplicates += 1;
            self.urgent = true;
            return;
        }
        if seg.wrapping_sub(self.next) >= RX_WINDOW {
            self.out_of_window += 1;
            return;
        }
        if seg != self.next {
            self.ooo
                .entry(seg)
                .or_insert_with(|| (flags, lane, data.to_vec()));
            self.urgent = true;
            return;
        }
        if !self.ooo.is_empty() {
            // this fills a hole: tell the sender at once
            self.urgent = true;
        }
        self.accept(flags, lane, data, out);
        self.next = self.next.wrapping_add(1);
        while let Some((flags, lane, data)) = self.ooo.remove(&self.next) {
            self.accept(flags, lane, &data, out);
            self.next = self.next.wrapping_add(1);
        }
    }

    fn accept(&mut self, flags: u8, lane: u16, data: &[u8], out: &mut Vec<(u16, Vec<u8>)>) {
        if flags & FLAG_FIRST != 0 {
            if self.asm_active {
                self.malformed += 1;
            }
            self.asm.clear();
            self.asm_lane = lane;
            self.asm_active = true;
        } else if !self.asm_active {
            self.malformed += 1;
            return;
        }
        self.asm.extend_from_slice(data);
        if flags & FLAG_LAST != 0 {
            out.push((self.asm_lane, std::mem::take(&mut self.asm)));
            self.asm_active = false;
        }
    }

    pub fn ack_frame(&mut self, now: Instant) -> Vec<u8> {
        self.need_ack = false;
        self.urgent = false;
        self.since_ack = 0;
        let held = self
            .last_arrival
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        let delay = (held / ACK_DELAY_UNIT_US).min(u16::MAX as u64) as u16;
        let mut mask = [0u8; SACK_BYTES];
        let mut n = 0usize;
        for (&seg, _) in self.ooo.range(self.next.wrapping_add(1)..) {
            let d = seg.wrapping_sub(self.next);
            if d == 0 || d as usize > SACK_BYTES * 8 {
                break;
            }
            let bit = (d - 1) as usize;
            mask[bit / 8] |= 1 << (bit % 8);
            n = n.max(bit / 8 + 1);
        }
        let mut f = Vec::with_capacity(8 + n);
        f.push(F_ACK);
        f.extend_from_slice(&self.next.to_le_bytes());
        f.extend_from_slice(&delay.to_le_bytes());
        f.push(n as u8);
        f.extend_from_slice(&mask[..n]);
        f
    }

    pub fn buffered(&self) -> usize {
        self.ooo.len()
    }
}

struct Partial {
    cnt: u8,
    got: u8,
    lane: u16,
    parts: Vec<Option<Vec<u8>>>,
    born: Instant,
}

/// Unreliable messages that came in pieces.
#[derive(Default)]
pub struct FragRx {
    partial: HashMap<u32, Partial>,
    pub dropped: u64,
}

pub const FRAG_TTL: Duration = Duration::from_secs(1);
pub const MAX_PARTIAL: usize = 32;

impl FragRx {
    pub fn insert(
        &mut self,
        lane: u16,
        msg: u32,
        idx: u8,
        cnt: u8,
        data: &[u8],
        now: Instant,
    ) -> Option<(u16, Vec<u8>)> {
        if self.partial.len() >= MAX_PARTIAL && !self.partial.contains_key(&msg) {
            self.expire(now);
            if self.partial.len() >= MAX_PARTIAL {
                // Drop the oldest
                if let Some((&oldest, _)) = self.partial.iter().min_by_key(|(_, p)| p.born) {
                    self.partial.remove(&oldest);
                    self.dropped += 1;
                }
            }
        }
        let p = self.partial.entry(msg).or_insert_with(|| Partial {
            cnt,
            got: 0,
            lane,
            parts: vec![None; cnt as usize],
            born: now,
        });
        if p.cnt != cnt || idx as usize >= p.parts.len() {
            return None;
        }
        if p.parts[idx as usize].is_none() {
            p.parts[idx as usize] = Some(data.to_vec());
            p.got += 1;
        }
        if p.got == p.cnt {
            let p = self.partial.remove(&msg).unwrap();
            let mut out = Vec::new();
            for part in p.parts.into_iter().flatten() {
                out.extend_from_slice(&part);
            }
            return Some((p.lane, out));
        }
        None
    }

    pub fn expire(&mut self, now: Instant) {
        let before = self.partial.len();
        self.partial
            .retain(|_, p| now.saturating_duration_since(p.born) < FRAG_TTL);
        self.dropped += (before - self.partial.len()) as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip() {
        let mut rec = Vec::new();
        rec.extend(unrel_frame(2, b"hello"));
        rec.extend(ping_frame(F_PING, 77));
        rec.extend(close_frame(1000, "bye"));
        let frames = parse(&rec).unwrap();
        assert_eq!(frames.len(), 3);
        match &frames[0] {
            Frame::Unrel { lane, data } => {
                assert_eq!(*lane, 2);
                assert_eq!(*data, b"hello");
            }
            f => panic!("{f:?}"),
        }
        assert!(matches!(frames[1], Frame::Ping(77)));
        assert!(matches!(frames[2], Frame::Close { reason: 1000, .. }));
        assert!(parse(&[0x01, 0, 9]).is_none());
        assert!(parse(&[0x99]).is_none());
    }

    #[test]
    fn lane_counters_match_a_scan() {
        let t0 = Instant::now();
        let mut tx = RelTx::default();
        let big = vec![7u8; MAX_SEG_PAYLOAD * 3 + 5];
        let check = |tx: &RelTx| {
            for l in 0..4u16 {
                assert_eq!(tx.lane_bytes(l), tx.lane_bytes_scan(l), "lane {l}");
            }
        };
        tx.push(0, b"a");
        tx.push(2, &big);
        tx.push(1, b"bb");
        check(&tx);
        let mut sent = 0;
        while let Some(_) = tx.take(t0, usize::MAX) {
            sent += 1;
            check(&tx);
            if sent == 3 {
                tx.push(3, b"late");
                check(&tx);
            }
        }
        // the first three segments acknowledged, then a selective ack, then everything
        tx.on_ack(3, &[], 0, t0 + Duration::from_millis(20));
        check(&tx);
        tx.on_ack(3, &[0b10], 0, t0 + Duration::from_millis(25));
        check(&tx);
        tx.on_ack(100, &[], 0, t0 + Duration::from_millis(30));
        check(&tx);
        assert_eq!(tx.lane_bytes(2), (0, 0));
    }

    #[test]
    fn reliable_in_order_with_loss_and_reassembly() {
        let mut tx = RelTx::default();
        let mut rx = RelRx::default();
        let big: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        tx.push(0, b"one");
        tx.push(0, &big);
        tx.push(1, b"three");
        let t0 = Instant::now();
        let mut sent = Vec::new();
        while let Some((f, _, _)) = tx.take(t0, usize::MAX) {
            sent.push(f);
        }
        assert_eq!(sent.len(), 1 + big.len().div_ceil(MAX_SEG_PAYLOAD) + 1);
        // Lose the second frame; deliver the rest.
        let mut got = Vec::new();
        for (i, f) in sent.iter().enumerate() {
            if i == 1 {
                continue;
            }
            for fr in parse(f).unwrap() {
                if let Frame::Rel {
                    seg,
                    flags,
                    lane,
                    data,
                } = fr
                {
                    rx.insert(seg, flags, lane, data, &mut got, t0);
                }
            }
        }
        assert_eq!(got.len(), 1, "only the first message before the hole");
        let ack = rx.ack_frame(t0);
        let (next, mask) = match &parse(&ack).unwrap()[0] {
            Frame::Ack { next, mask, .. } => (*next, mask.to_vec()),
            f => panic!("{f:?}"),
        };
        assert_eq!(next, 1);
        let later = t0 + Duration::from_millis(5);
        assert!(tx.on_ack(next, &mask, 0, later) == 1);
        // Not yet: a smoothed RTT plus the reordering allowance has not passed.
        assert!(tx.take(later, usize::MAX).is_none());
        // Then the hole is retransmitted before its RTO (segments sent after it arrived).
        let later = t0 + Duration::from_millis(10);
        let (f, _, retx) = tx.take(later, usize::MAX).expect("fast retransmit");
        assert_eq!(tx.fast_retransmits, 1);
        assert!(retx);
        for fr in parse(&f).unwrap() {
            if let Frame::Rel {
                seg,
                flags,
                lane,
                data,
            } = fr
            {
                rx.insert(seg, flags, lane, data, &mut got, t0);
            }
        }
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].1, b"one");
        assert_eq!(got[1].1, big);
        assert_eq!(got[2], (1, b"three".to_vec()));
        let ack = rx.ack_frame(later);
        if let Frame::Ack {
            next,
            mask,
            delay_us,
        } = &parse(&ack).unwrap()[0]
        {
            tx.on_ack(*next, mask, *delay_us, later);
        }
        assert!(tx.is_empty());
        assert_eq!(tx.unacked_bytes, 0);
        for l in 0..4u16 {
            assert_eq!(tx.lane_bytes(l), tx.lane_bytes_scan(l));
        }
    }

    #[test]
    fn timeout_retransmits() {
        let mut tx = RelTx::default();
        tx.push(0, b"x");
        let t0 = Instant::now();
        assert!(tx.take(t0, usize::MAX).is_some());
        assert!(tx
            .take(t0 + Duration::from_millis(10), usize::MAX)
            .is_none());
        let (_, _, retx) = tx
            .take(t0 + Duration::from_millis(400), usize::MAX)
            .unwrap();
        assert!(retx);
    }

    #[test]
    fn fragments_reassemble() {
        let data: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
        let frames = frag_frames(1, 9, &data).unwrap();
        let mut rx = FragRx::default();
        let now = Instant::now();
        let mut out = None;
        for f in frames.iter().rev() {
            for fr in parse(f).unwrap() {
                if let Frame::Frag {
                    lane,
                    msg,
                    idx,
                    cnt,
                    data,
                } = fr
                {
                    out = rx.insert(lane, msg, idx, cnt, data, now).or(out);
                }
            }
        }
        assert_eq!(out, Some((1, data)));
    }
}
