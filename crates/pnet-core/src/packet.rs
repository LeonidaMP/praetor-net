//! Authenticated datagram records with in-place rekeying.
//!
//! Cleartext header (21 bytes, used as AEAD associated data):
//!
//! ```text
//! 0   type     0x10 data, 0x11 reliable data, 0x12 reliable ack,
//!              0x14 path challenge, 0x15 path response
//! 1   conn     u32 LE session id
//! 5   epoch    u32 LE key epoch, starts at 0
//! 9   seq      u32 LE monotonic per sender within the epoch
//! 13  ack      u32 LE highest received peer sequence
//! 17  ack_bits u32 LE 1 = ack-1-i was received
//! 21  ciphertext || 16-byte Poly1305 tag
//! ```
//!
//! Nonce = direction (u32 LE) || epoch (u32 LE) || sequence (u32 LE). A rekey
//! moves both keys and nonces to a new epoch, so a sequence reset cannot reuse
//! a nonce. The next key is `HMAC-SHA256(current_key, label || next_epoch)`.
//! The chain is one-way: a later key does not recover an earlier one. A
//! receiver keeps a short window of old epochs for reordered records; records
//! from an epoch outside that window are rejected before decryption.
//!
//! There is no nonce or length field on the wire. The 37-byte overhead keeps
//! one snapshot inside a 1,200-byte datagram.

use anyhow::{bail, Result};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const HDR: usize = 21;
pub const TAG: usize = 16;
pub const OVERHEAD: usize = HDR + TAG;
/// Safe datagram payload for a 1500-byte path, with IPv6's 1280 minimum in
/// mind (20-byte IPv6 header + 8-byte UDP = 28).
pub const MAX_DATAGRAM: usize = 1200;
pub const MAX_PLAIN: usize = MAX_DATAGRAM - OVERHEAD;

pub const TYPE_DATA: u8 = 0x10;
pub const TYPE_REL: u8 = 0x11;
pub const TYPE_REL_ACK: u8 = 0x12;
/// Proves that a new source address can receive before the server switches.
pub const TYPE_PATH_CHALLENGE: u8 = 0x14;
pub const TYPE_PATH_RESPONSE: u8 = 0x15;

/// A sender rotates its key before the sequence can wrap.
pub const DEFAULT_REKEY_RECORDS: u32 = 1 << 24;
/// How far ahead of the current epoch a record may jump. A receiver derives
/// each skipped key, so an unbounded jump would be CPU work for one datagram.
pub const MAX_EPOCH_JUMP: u32 = 64;
/// Old epochs kept for reordered records after a rekey.
pub const KEEP_EPOCHS: usize = 4;

/// Nonce direction domain. A session has one key per direction.
pub const DIR_C2S: u32 = 1;
pub const DIR_S2C: u32 = 2;

const LABEL_REKEY: &[u8] = b"PRAETOR/1/rekey";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub ty: u8,
    pub conn: u32,
    pub epoch: u32,
    pub seq: u32,
    pub ack: u32,
    pub ack_bits: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HDR] {
        let mut out = [0u8; HDR];
        out[0] = self.ty;
        out[1..5].copy_from_slice(&self.conn.to_le_bytes());
        out[5..9].copy_from_slice(&self.epoch.to_le_bytes());
        out[9..13].copy_from_slice(&self.seq.to_le_bytes());
        out[13..17].copy_from_slice(&self.ack.to_le_bytes());
        out[17..21].copy_from_slice(&self.ack_bits.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Header> {
        if buf.len() < HDR {
            return None;
        }
        Some(Header {
            ty: buf[0],
            conn: u32::from_le_bytes(buf[1..5].try_into().ok()?),
            epoch: u32::from_le_bytes(buf[5..9].try_into().ok()?),
            seq: u32::from_le_bytes(buf[9..13].try_into().ok()?),
            ack: u32::from_le_bytes(buf[13..17].try_into().ok()?),
            ack_bits: u32::from_le_bytes(buf[17..21].try_into().ok()?),
        })
    }
}

fn rekey_hmac(key: &[u8; 32], epoch: u32) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(LABEL_REKEY);
    mac.update(&epoch.to_le_bytes());
    mac.finalize().into_bytes().into()
}

/// Sending half. Keeps its own reusable buffer so a 20 Hz snapshot send does
/// not allocate for every player.
pub struct TxKey {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
    epoch: u32,
    seq: u32,
    dir: u32,
    rekey_after: u32,
    buf: Vec<u8>,
}

/// What sealing one 120-byte packet costs on this machine with this build, in
/// nanoseconds. Takes about a millisecond.
pub fn seal_cost_ns() -> u64 {
    const ROUNDS: u32 = 1_000;
    let mut key = TxKey::new(&[7; 32], 1);
    let start = std::time::Instant::now();
    for _ in 0..ROUNDS {
        let _ = std::hint::black_box(key.seal(1, 1, 0, 0, &[0; 120]));
    }
    (start.elapsed() / ROUNDS).as_nanos() as u64
}

impl TxKey {
    pub fn new(key: &[u8; 32], dir: u32) -> Self {
        Self::with_rekey_after(key, dir, DEFAULT_REKEY_RECORDS)
    }

    /// Test and tuning hook: rotate after `records` records in one epoch.
    pub fn with_rekey_after(key: &[u8; 32], dir: u32, records: u32) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            key: *key,
            epoch: 0,
            seq: 0,
            dir,
            rekey_after: records.max(1),
            buf: Vec::with_capacity(MAX_DATAGRAM),
        }
    }

    pub fn next_seq(&self) -> u32 {
        self.seq
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn rekey_after(&self) -> u32 {
        self.rekey_after
    }

    pub fn records_left(&self) -> u32 {
        self.rekey_after.saturating_sub(self.seq)
    }

    fn rotate(&mut self) -> Result<()> {
        if self.epoch == u32::MAX {
            bail!("packet key epoch is exhausted; the session must reconnect");
        }
        let next = self.epoch + 1;
        self.key = rekey_hmac(&self.key, next);
        self.cipher = ChaCha20Poly1305::new_from_slice(&self.key).expect("32-byte key");
        self.epoch = next;
        self.seq = 0;
        Ok(())
    }

    /// Encrypt one record. `plain` must fit in [`MAX_PLAIN`].
    pub fn seal(
        &mut self,
        ty: u8,
        conn: u32,
        ack: u32,
        ack_bits: u32,
        plain: &[u8],
    ) -> Result<&[u8]> {
        if plain.len() > MAX_PLAIN {
            bail!("payload {} exceeds {} bytes", plain.len(), MAX_PLAIN);
        }
        // Rekey before the sequence space runs out. The header carries the
        // epoch, so a lost snapshot cannot desynchronise the key schedule.
        if self.seq >= self.rekey_after {
            self.rotate()?;
        }
        let header = Header {
            ty,
            conn,
            epoch: self.epoch,
            seq: self.seq,
            ack,
            ack_bits,
        }
        .encode();
        self.buf.clear();
        self.buf.extend_from_slice(&header);
        self.buf.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce(self.dir, self.epoch, self.seq)),
                &header,
                &mut self.buf[HDR..],
            )
            .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;
        self.buf.extend_from_slice(&tag);
        self.seq = self.seq.wrapping_add(1);
        Ok(&self.buf)
    }

    /// Take the next record's header (epoch and sequence) and the key to seal it with, without
    /// encrypting yet: the caller can encrypt after releasing whatever lock guards this key, so
    /// other threads do not wait for the AEAD. Records are numbered in the order reserved.
    pub fn reserve(&mut self, ty: u8, conn: u32, ack: u32, ack_bits: u32) -> Result<Reserved> {
        if self.seq >= self.rekey_after {
            self.rotate()?;
        }
        let header = Header {
            ty,
            conn,
            epoch: self.epoch,
            seq: self.seq,
            ack,
            ack_bits,
        }
        .encode();
        let nonce = nonce(self.dir, self.epoch, self.seq);
        self.seq = self.seq.wrapping_add(1);
        Ok(Reserved {
            header,
            nonce,
            cipher: self.cipher.clone(),
        })
    }
}

/// One record's header and key, reserved by [`TxKey::reserve`] and sealed later.
pub struct Reserved {
    header: [u8; HDR],
    nonce: [u8; 12],
    cipher: ChaCha20Poly1305,
}

impl Reserved {
    /// Encrypt `plain` (at most [`MAX_PLAIN`] bytes) into `out`: the whole datagram.
    pub fn seal_into(&self, plain: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if plain.len() > MAX_PLAIN {
            bail!("payload {} exceeds {} bytes", plain.len(), MAX_PLAIN);
        }
        out.clear();
        out.reserve(HDR + plain.len() + TAG);
        out.extend_from_slice(&self.header);
        out.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&self.nonce),
                &self.header,
                &mut out[HDR..],
            )
            .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;
        out.extend_from_slice(&tag);
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct Window {
    highest: u32,
    bits: u32,
    started: bool,
}

impl Window {
    fn ack(&self) -> (u32, u32) {
        if !self.started {
            // No packet has been received yet. MAX means "no ACK" and stops
            // the server from treating a fresh session as having acked seq 0.
            (u32::MAX, 0)
        } else {
            (self.highest, self.bits)
        }
    }

    fn candidate(&self, seq: u32) -> bool {
        if !self.started {
            return true;
        }
        let d = seq.wrapping_sub(self.highest) as i32;
        if d > 0 {
            return true;
        }
        if d == 0 || d <= -32 {
            return false;
        }
        let bit = (-d - 1) as u32;
        self.bits & (1u32 << bit) == 0
    }

    fn commit(&mut self, seq: u32) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bits = 0;
            return;
        }
        let d = seq.wrapping_sub(self.highest) as i32;
        if d > 0 {
            if d >= 32 {
                self.bits = 0;
            } else {
                self.bits <<= d;
                self.bits |= 1 << (d - 1);
            }
            self.highest = seq;
        } else if d < 0 && d > -32 {
            let bit = (-d - 1) as u32;
            self.bits |= 1u32 << bit;
        }
    }
}

struct PreviousKey {
    epoch: u32,
    cipher: ChaCha20Poly1305,
    window: Window,
}

/// Receiving half. Rejects replays and records encrypted under an epoch that
/// is too old to matter. A future epoch is derived forward from the chain.
pub struct RxKey {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
    dir: u32,
    epoch: u32,
    window: Window,
    previous: std::collections::VecDeque<PreviousKey>,
}

impl RxKey {
    pub fn new(key: &[u8; 32], dir: u32) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            key: *key,
            dir,
            epoch: 0,
            window: Window::default(),
            previous: std::collections::VecDeque::with_capacity(KEEP_EPOCHS),
        }
    }

    pub fn ack(&self) -> (u32, u32) {
        self.window.ack()
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    fn advance_to(&mut self, epoch: u32) -> bool {
        if epoch <= self.epoch {
            return true;
        }
        if epoch - self.epoch > MAX_EPOCH_JUMP {
            return false;
        }
        while self.epoch < epoch {
            let next = self.epoch + 1;
            let key = rekey_hmac(&self.key, next);
            let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
            let old_cipher = std::mem::replace(&mut self.cipher, cipher);
            let old_window = std::mem::take(&mut self.window);
            self.previous.push_back(PreviousKey {
                epoch: self.epoch,
                cipher: old_cipher,
                window: old_window,
            });
            self.key = key;
            self.epoch = next;
        }
        while self.previous.len() > KEEP_EPOCHS {
            self.previous.pop_front();
        }
        true
    }

    /// Decrypt a record in place. The header is returned, and `buf[..plain_len]`
    /// holds the plaintext after the call.
    pub fn open(&mut self, buf: &mut [u8]) -> Option<(Header, usize)> {
        if buf.len() < OVERHEAD {
            return None;
        }
        let header = Header::decode(buf)?;
        if !self.advance_to(header.epoch) {
            return None;
        }
        if header.epoch == self.epoch {
            if !self.window.candidate(header.seq) {
                return None;
            }
            let plain_len = decrypt(&self.cipher, self.dir, &header, buf)?;
            self.window.commit(header.seq);
            return Some((header, plain_len));
        }
        let previous = self
            .previous
            .iter_mut()
            .find(|previous| previous.epoch == header.epoch)?;
        if !previous.window.candidate(header.seq) {
            return None;
        }
        let plain_len = decrypt(&previous.cipher, self.dir, &header, buf)?;
        previous.window.commit(header.seq);
        Some((header, plain_len))
    }
}

fn decrypt(cipher: &ChaCha20Poly1305, dir: u32, header: &Header, buf: &mut [u8]) -> Option<usize> {
    let mut aad = [0u8; HDR];
    aad.copy_from_slice(&buf[..HDR]);
    let plain_len = buf.len() - OVERHEAD;
    let mut tag_bytes = [0u8; TAG];
    tag_bytes.copy_from_slice(&buf[buf.len() - TAG..]);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce(dir, header.epoch, header.seq)),
            &aad,
            &mut buf[HDR..HDR + plain_len],
            Tag::from_slice(&tag_bytes),
        )
        .ok()?;
    Some(plain_len)
}

fn nonce(dir: u32, epoch: u32, seq: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&dir.to_le_bytes());
    out[4..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..].copy_from_slice(&seq.to_le_bytes());
    out
}

#[cfg(test)]
mod reserve_tests {
    use super::*;

    #[test]
    fn reserved_records_match_seal_and_open() {
        let key = [7u8; 32];
        // the same key schedule twice: one seals in place, one reserves and seals later
        let mut a = TxKey::with_rekey_after(&key, DIR_S2C, 3);
        let mut b = TxKey::with_rekey_after(&key, DIR_S2C, 3);
        let mut rx = RxKey::new(&key, DIR_S2C);
        let mut out = Vec::new();
        for i in 0..10u32 {
            let plain = vec![i as u8; 50 + i as usize];
            let sealed = a.seal(TYPE_DATA, 42, 0, 0, &plain).unwrap().to_vec();
            let r = b.reserve(TYPE_DATA, 42, 0, 0).unwrap();
            r.seal_into(&plain, &mut out).unwrap();
            assert_eq!(sealed, out, "record {i} differs (rekey every 3)");
            let mut buf = out.clone();
            let (h, len) = rx.open(&mut buf).expect("opens");
            assert_eq!(h.conn, 42);
            assert_eq!(&buf[HDR..HDR + len], &plain[..]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (TxKey, RxKey) {
        let key = [7u8; 32];
        (TxKey::new(&key, 1), RxKey::new(&key, 1))
    }

    #[test]
    fn roundtrip_and_replay_rejected() {
        let (mut tx, mut rx) = pair();
        let packet = tx.seal(TYPE_DATA, 42, 0, 0, b"hello").unwrap().to_vec();
        let mut buf = packet.clone();
        let (h, len) = rx.open(&mut buf).unwrap();
        assert_eq!(h.conn, 42);
        assert_eq!(&buf[HDR..HDR + len], b"hello");
        let mut again = packet;
        assert!(rx.open(&mut again).is_none());
    }

    #[test]
    fn tamper_is_rejected() {
        let (mut tx, mut rx) = pair();
        let mut packet = tx.seal(TYPE_DATA, 1, 0, 0, b"payload").unwrap().to_vec();
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(rx.open(&mut packet).is_none());
    }

    #[test]
    fn ack_bits_track_out_of_order() {
        let (mut tx, mut rx) = pair();
        for i in 0..4 {
            let mut p = tx.seal(TYPE_DATA, 1, 0, 0, &[i as u8]).unwrap().to_vec();
            if i != 2 {
                assert!(rx.open(&mut p).is_some());
            }
        }
        let (ack, bits) = rx.ack();
        assert_eq!(ack, 3);
        assert_eq!(bits & 0b10, 0b10);
    }

    #[test]
    fn window_is_32_and_never_panics() {
        let (mut tx, mut rx) = pair();
        let mut packets = Vec::new();
        for i in 0..40u32 {
            packets.push(
                tx.seal(TYPE_DATA, 1, 0, 0, &i.to_le_bytes())
                    .unwrap()
                    .to_vec(),
            );
        }
        // Receive everything except 8 and 9. Highest becomes 39.
        for i in (0..40u32).filter(|i| *i != 8 && *i != 9) {
            let mut p = packets[i as usize].clone();
            assert!(rx.open(&mut p).is_some(), "packet {i}");
        }
        // 32 behind is outside the window and must be rejected, not panic.
        let mut behind32 = packets[7].clone();
        assert!(rx.open(&mut behind32).is_none());
        // 31 behind is inside the window and must be accepted once.
        let mut behind31 = packets[8].clone();
        assert!(rx.open(&mut behind31).is_some());
        let mut again = packets[8].clone();
        assert!(rx.open(&mut again).is_none());
        let mut behind9 = packets[9].clone();
        assert!(rx.open(&mut behind9).is_some());
    }

    #[test]
    fn header_is_21_bytes() {
        let h = Header {
            ty: 1,
            conn: 2,
            epoch: 3,
            seq: 4,
            ack: 5,
            ack_bits: 6,
        };
        let bytes = h.encode();
        assert_eq!(bytes.len(), HDR);
        assert_eq!(Header::decode(&bytes), Some(h));
    }

    #[test]
    fn rekey_rotates_before_the_sequence_wraps() {
        let key = [9u8; 32];
        let mut tx = TxKey::with_rekey_after(&key, DIR_C2S, 4);
        let mut rx = RxKey::new(&key, DIR_C2S);
        for i in 0..12u32 {
            let packet = tx
                .seal(TYPE_DATA, 7, 0, 0, &i.to_le_bytes())
                .unwrap()
                .to_vec();
            assert_eq!(Header::decode(&packet).unwrap().epoch, i / 4);
            let mut buf = packet;
            assert!(rx.open(&mut buf).is_some(), "record {i}");
        }
        assert_eq!(tx.epoch(), 2);
        assert_eq!(rx.epoch(), 2);
    }

    #[test]
    fn old_epoch_records_are_kept_for_the_overlap_then_rejected() {
        let key = [3u8; 32];
        let mut tx = TxKey::with_rekey_after(&key, DIR_C2S, 2);
        let mut rx = RxKey::new(&key, DIR_C2S);
        let mut stale = Vec::new();
        for i in 0..12u32 {
            let packet = tx
                .seal(TYPE_DATA, 1, 0, 0, &i.to_le_bytes())
                .unwrap()
                .to_vec();
            if i == 0 {
                stale.push(packet.clone());
            }
            if i == 8 {
                stale.push(packet.clone());
            }
            let mut buf = packet;
            assert!(rx.open(&mut buf).is_some(), "record {i}");
        }
        assert_eq!(rx.epoch(), 5);
        // Epoch 0 is more than KEEP_EPOCHS behind and must be dropped.
        let mut old = stale[0].clone();
        assert!(rx.open(&mut old).is_none());
        // Epoch 4 (one behind) is still in the overlap window. It was already
        // received, so the replay window is what rejects it.
        let mut recent = stale[1].clone();
        assert!(rx.open(&mut recent).is_none());
    }

    #[test]
    fn a_lost_keyframe_does_not_break_the_chain() {
        let key = [5u8; 32];
        let mut tx = TxKey::with_rekey_after(&key, DIR_S2C, 2);
        let mut rx = RxKey::new(&key, DIR_S2C);
        let first = tx.seal(TYPE_DATA, 1, 0, 0, b"a").unwrap().to_vec();
        let mut first = first;
        assert!(rx.open(&mut first).is_some());
        // Every record in epochs 1..5 is lost. The next record names epoch 5
        // and the receiver derives the chain on demand.
        for _ in 0..10 {
            let _ = tx.seal(TYPE_DATA, 1, 0, 0, b"lost").unwrap();
        }
        let later = tx.seal(TYPE_DATA, 1, 0, 0, b"b").unwrap().to_vec();
        assert_eq!(Header::decode(&later).unwrap().epoch, 5);
        let mut buf = later;
        assert!(rx.open(&mut buf).is_some());
        assert_eq!(rx.epoch(), 5);
        // A record from the first epoch is outside the overlap window now.
        let mut old = first;
        assert!(rx.open(&mut old).is_none());
    }

    #[test]
    fn an_epoch_too_far_ahead_is_rejected_without_derivation() {
        let key = [1u8; 32];
        let mut tx = TxKey::new(&key, DIR_S2C);
        let mut packet = tx.seal(TYPE_DATA, 1, 0, 0, b"x").unwrap().to_vec();
        packet[5..9].copy_from_slice(&(MAX_EPOCH_JUMP + 1).to_le_bytes());
        let mut rx = RxKey::new(&key, DIR_S2C);
        assert!(rx.open(&mut packet).is_none());
        assert_eq!(rx.epoch(), 0);
    }

    #[test]
    fn sequence_reset_in_a_new_epoch_is_a_new_nonce() {
        let key = [2u8; 32];
        let mut tx = TxKey::with_rekey_after(&key, DIR_C2S, 1);
        let a = tx.seal(TYPE_DATA, 1, 0, 0, b"a").unwrap().to_vec();
        let b = tx.seal(TYPE_DATA, 1, 0, 0, b"b").unwrap().to_vec();
        let (ha, hb) = (Header::decode(&a).unwrap(), Header::decode(&b).unwrap());
        assert_eq!((ha.epoch, ha.seq), (0, 0));
        assert_eq!((hb.epoch, hb.seq), (1, 0));
        assert_ne!(ha.epoch, hb.epoch);
    }
}
