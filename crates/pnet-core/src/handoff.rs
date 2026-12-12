//! Cross-shard entity handoff with signed, expiring tickets.
//!
//! A shard border crossing is a three-step protocol. The source keeps
//! authority while it prepares an export. The target receives and validates
//! the ticket but does not gain authority. Only `commit` on the target moves
//! authority, and the caller then releases the entity on the source.
//!
//! The ticket is signed by the source shard, so a target only accepts an
//! entity from a shard whose public key it already trusts. The entity state is
//! part of the signed payload; a modified name, position or player id breaks
//! the signature.

use std::collections::HashMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const HANDOFF_VERSION: u8 = 1;
/// Short lifetime. A prepared export must complete or abort quickly, because
/// the source keeps authority and the ticket is a one-shot capability.
pub const MAX_TTL_SECS: u64 = 300;
pub const MAX_TICKET_BYTES: usize = 4096;
pub const MAX_NAME_BYTES: usize = 64;

/// Create a fresh Ed25519 handoff keypair. The secret is 32 raw bytes and the
/// public key is 32 raw bytes, ready for a private key file and a trust file.
pub fn keygen() -> HandoffResult<([u8; 32], [u8; 32])> {
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|_| HandoffError::Malformed)?;
    let key = SigningKey::from_bytes(&secret);
    Ok((secret, key.verifying_key().to_bytes()))
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ShardId(pub u32);

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "shard-{}", self.0)
    }
}

/// The part of an entity that crosses a shard boundary. A game adapter may
/// extend this in its own layer, but the transport-level identity and pose are
/// always signed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EntitySnapshot {
    pub player_id: u64,
    pub slot: u32,
    pub name: String,
    pub position: [f32; 3],
    pub yaw: f32,
    pub health: i32,
    pub character_hash: u64,
    pub model: u32,
}

impl EntitySnapshot {
    fn validate(&self) -> Result<(), HandoffError> {
        if self.player_id == 0 || self.slot >= 8192 {
            return Err(HandoffError::Malformed);
        }
        if self.name.is_empty() || self.name.len() > MAX_NAME_BYTES {
            return Err(HandoffError::Malformed);
        }
        if self.name.chars().any(char::is_control) {
            return Err(HandoffError::Malformed);
        }
        if !self.position.iter().all(|value| value.is_finite()) || !self.yaw.is_finite() {
            return Err(HandoffError::Malformed);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffError {
    Malformed,
    BadSignature,
    Expired,
    WrongTarget,
    Version,
    Duplicate,
    Unknown,
}

impl fmt::Display for HandoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed handoff ticket",
            Self::BadSignature => "bad handoff ticket signature",
            Self::Expired => "handoff ticket expired",
            Self::WrongTarget => "handoff ticket is for another shard",
            Self::Version => "unsupported handoff ticket version",
            Self::Duplicate => "entity is already held or pending",
            Self::Unknown => "entity is not in the expected handoff state",
        })
    }
}

impl std::error::Error for HandoffError {}

pub type HandoffResult<T> = std::result::Result<T, HandoffError>;

#[derive(Serialize)]
struct TicketPayload<'a> {
    version: u8,
    source: ShardId,
    target: ShardId,
    entity: &'a EntitySnapshot,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HandoffTicket {
    pub version: u8,
    pub source: ShardId,
    pub target: ShardId,
    pub entity: EntitySnapshot,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

impl HandoffTicket {
    /// Sign an export from `source` to `target`. The source keeps authority;
    /// this only creates the capability that the target can validate.
    pub fn issue(
        signing_key: &[u8; 32],
        source: ShardId,
        target: ShardId,
        entity: EntitySnapshot,
        ttl_secs: u64,
        now: u64,
    ) -> HandoffResult<Self> {
        if source == target {
            return Err(HandoffError::WrongTarget);
        }
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(HandoffError::Malformed);
        }
        entity.validate()?;
        let expires_at = now.checked_add(ttl_secs).ok_or(HandoffError::Malformed)?;
        let mut ticket = Self {
            version: HANDOFF_VERSION,
            source,
            target,
            entity,
            issued_at: now,
            expires_at,
            signature: Vec::new(),
        };
        let payload = ticket.payload();
        let key = SigningKey::from_bytes(signing_key);
        ticket.signature = key.sign(&payload).to_bytes().to_vec();
        Ok(ticket)
    }

    fn payload(&self) -> Vec<u8> {
        bincode::serialize(&TicketPayload {
            version: self.version,
            source: self.source,
            target: self.target,
            entity: &self.entity,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
        .expect("handoff payload is serializable")
    }

    /// Verify the signature, target shard and lifetime.
    pub fn verify(
        &self,
        source_public: &[u8; 32],
        expected_target: ShardId,
        now: u64,
    ) -> HandoffResult<()> {
        if self.version != HANDOFF_VERSION {
            return Err(HandoffError::Version);
        }
        if self.target != expected_target || self.source == self.target {
            return Err(HandoffError::WrongTarget);
        }
        let bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| HandoffError::Malformed)?;
        let key =
            VerifyingKey::from_bytes(source_public).map_err(|_| HandoffError::BadSignature)?;
        key.verify_strict(&self.payload(), &Signature::from_bytes(&bytes))
            .map_err(|_| HandoffError::BadSignature)?;
        if self.expires_at <= self.issued_at {
            return Err(HandoffError::Malformed);
        }
        self.entity.validate()?;
        if now > self.expires_at {
            return Err(HandoffError::Expired);
        }
        Ok(())
    }

    pub fn encode(&self) -> HandoffResult<Vec<u8>> {
        let bytes = bincode::serialize(self).map_err(|_| HandoffError::Malformed)?;
        if bytes.len() > MAX_TICKET_BYTES {
            return Err(HandoffError::Malformed);
        }
        Ok(bytes)
    }

    pub fn decode(data: &[u8]) -> HandoffResult<Self> {
        if data.is_empty() || data.len() > MAX_TICKET_BYTES {
            return Err(HandoffError::Malformed);
        }
        let ticket: Self = bincode::deserialize(data).map_err(|_| HandoffError::Malformed)?;
        if ticket.version != HANDOFF_VERSION {
            return Err(HandoffError::Version);
        }
        Ok(ticket)
    }
}

/// Returned when an export is prepared. It is informational: the source keeps
/// authority until it sees the target commit and calls `release`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportGuard {
    pub player_id: u64,
    pub target: ShardId,
    pub expires_at: u64,
}

struct PendingImport {
    entity: EntitySnapshot,
    /// The ticket lifetime also bounds how long a staged import can block the
    /// player id on the target.
    expires_at: u64,
}

/// One shard's view of a handoff. Both sides use the same type.
pub struct HandoffManager {
    shard: ShardId,
    /// Entities whose authority this shard owns.
    held: HashMap<u64, EntitySnapshot>,
    /// Prepared exports, keyed by player id.
    exports: HashMap<u64, ShardId>,
    /// Imports that passed ticket verification but are not committed.
    pending: HashMap<u64, PendingImport>,
    /// Entities that gained authority here through commit.
    committed: HashMap<u64, EntitySnapshot>,
}

impl HandoffManager {
    pub fn new(shard: ShardId) -> Self {
        Self {
            shard,
            held: HashMap::new(),
            exports: HashMap::new(),
            pending: HashMap::new(),
            committed: HashMap::new(),
        }
    }

    pub fn shard(&self) -> ShardId {
        self.shard
    }

    /// Register an entity that this shard already owns. Calling this for an
    /// entity that is already held is a duplicate.
    pub fn hold(&mut self, entity: EntitySnapshot) -> HandoffResult<()> {
        entity.validate()?;
        if self.duplicate(entity.player_id) {
            return Err(HandoffError::Duplicate);
        }
        self.held.insert(entity.player_id, entity);
        Ok(())
    }

    /// Drop authority for an entity after the target committed. The
    /// committed record goes too: an entity that crossed in earlier and now
    /// leaves must be importable again when it comes back.
    pub fn release(&mut self, player_id: u64) -> Option<EntitySnapshot> {
        self.exports.remove(&player_id);
        self.committed.remove(&player_id);
        self.held.remove(&player_id)
    }

    /// Prepare an export and leave authority at the source. The entity must
    /// already be registered with `hold`; prepare does not claim authority.
    pub fn prepare_export(
        &mut self,
        entity: EntitySnapshot,
        target: ShardId,
        signing_key: &[u8; 32],
        ttl_secs: u64,
        now: u64,
    ) -> HandoffResult<(HandoffTicket, ExportGuard)> {
        if target == self.shard {
            return Err(HandoffError::WrongTarget);
        }
        entity.validate()?;
        let player_id = entity.player_id;
        if self.exports.contains_key(&player_id) {
            return Err(HandoffError::Duplicate);
        }
        // A shard can only export authority it already holds. This prevents a
        // local caller from creating a second source for an entity.
        if !self.held.contains_key(&player_id) {
            return Err(HandoffError::Unknown);
        }
        let ticket = HandoffTicket::issue(signing_key, self.shard, target, entity, ttl_secs, now)?;
        let expires_at = ticket.expires_at;
        self.exports.insert(player_id, target);
        Ok((
            ticket,
            ExportGuard {
                player_id,
                target,
                expires_at,
            },
        ))
    }

    /// Validate and stage an import. This does not move authority.
    pub fn accept_import(
        &mut self,
        ticket: HandoffTicket,
        source_public: &[u8; 32],
        now: u64,
    ) -> HandoffResult<EntitySnapshot> {
        ticket.verify(source_public, self.shard, now)?;
        let player_id = ticket.entity.player_id;
        if self.duplicate(player_id) {
            return Err(HandoffError::Duplicate);
        }
        let expires_at = ticket.expires_at;
        let entity = ticket.entity;
        self.pending.insert(
            player_id,
            PendingImport {
                entity: entity.clone(),
                expires_at,
            },
        );
        Ok(entity)
    }

    /// Move authority on the target. The source must call `release` after it
    /// observes this commit.
    pub fn commit(&mut self, player_id: u64) -> HandoffResult<EntitySnapshot> {
        let pending = self
            .pending
            .remove(&player_id)
            .ok_or(HandoffError::Unknown)?;
        let entity = pending.entity;
        if self.committed.contains_key(&player_id) || self.held.contains_key(&player_id) {
            return Err(HandoffError::Duplicate);
        }
        self.committed.insert(player_id, entity.clone());
        self.held.insert(player_id, entity.clone());
        Ok(entity)
    }

    /// Drop staged imports whose ticket has expired. A source crash after
    /// Import must not block the player id forever.
    pub fn prune_expired(&mut self, now: u64) {
        self.pending.retain(|_, pending| pending.expires_at >= now);
    }

    /// Cancel a prepared export or a pending import. The source keeps its
    /// entity, so authority never leaves it.
    pub fn abort(&mut self, player_id: u64) -> bool {
        let pending = self.pending.remove(&player_id).is_some();
        let export = self.exports.remove(&player_id).is_some();
        pending || export
    }

    /// True when this shard already holds, exports, stages or committed the
    /// entity. A second import must fail with `Duplicate`.
    pub fn duplicate(&self, player_id: u64) -> bool {
        self.held.contains_key(&player_id)
            || self.exports.contains_key(&player_id)
            || self.pending.contains_key(&player_id)
            || self.committed.contains_key(&player_id)
    }

    /// True when this shard has authority for the entity.
    pub fn holds(&self, player_id: u64) -> bool {
        self.held.contains_key(&player_id)
    }

    pub fn is_pending(&self, player_id: u64) -> bool {
        self.pending.contains_key(&player_id)
    }

    pub fn is_committed(&self, player_id: u64) -> bool {
        self.committed.contains_key(&player_id)
    }

    pub fn is_exporting(&self, player_id: u64) -> bool {
        self.exports.contains_key(&player_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn keypair() -> ([u8; 32], [u8; 32]) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        (signing.to_bytes(), signing.verifying_key().to_bytes())
    }

    fn entity(player_id: u64) -> EntitySnapshot {
        EntitySnapshot {
            player_id,
            slot: (player_id - 1) as u32,
            name: format!("player-{player_id}"),
            position: [10.0, 0.5, -3.0],
            yaw: 1.25,
            health: 90,
            character_hash: 0xabc,
            model: 12,
        }
    }

    #[test]
    fn an_entity_can_cross_back_and_forth() {
        let (secret_a, public_a) = keypair();
        let (secret_b, public_b) = (secret_a, public_a);
        let mut a = HandoffManager::new(ShardId(1));
        let mut b = HandoffManager::new(ShardId(2));
        let mover = entity(77);
        a.hold(mover.clone()).unwrap();
        for round in 0..3 {
            let (ticket, _) = a
                .prepare_export(mover.clone(), ShardId(2), &secret_a, 30, NOW)
                .unwrap();
            b.accept_import(ticket, &public_a, NOW).unwrap();
            b.commit(77).unwrap();
            a.release(77);
            assert!(b.holds(77) && !a.holds(77), "round {round} A->B");
            let (ticket, _) = b
                .prepare_export(mover.clone(), ShardId(1), &secret_b, 30, NOW)
                .unwrap();
            a.accept_import(ticket, &public_b, NOW).unwrap();
            a.commit(77).unwrap();
            b.release(77);
            assert!(a.holds(77) && !b.holds(77), "round {round} B->A");
        }
    }

    #[test]
    fn prepare_without_holding_is_rejected() {
        let (secret, _public) = keypair();
        let mut source = HandoffManager::new(ShardId(1));
        assert_eq!(
            source.prepare_export(entity(7), ShardId(2), &secret, 30, NOW),
            Err(HandoffError::Unknown)
        );
    }

    #[test]
    fn an_expired_pending_import_releases_the_player_id() {
        let (secret, public) = keypair();
        let mut source = HandoffManager::new(ShardId(1));
        let mut target = HandoffManager::new(ShardId(2));
        source.hold(entity(7)).unwrap();
        let (ticket, _guard) = source
            .prepare_export(entity(7), ShardId(2), &secret, 30, NOW)
            .unwrap();
        target.accept_import(ticket, &public, NOW).unwrap();
        assert!(target.is_pending(7));
        target.prune_expired(NOW + 31);
        assert!(!target.is_pending(7));
        assert_eq!(target.commit(7), Err(HandoffError::Unknown));
    }

    #[test]
    fn generated_keypair_has_a_matching_public_key() {
        let (secret, public) = keygen().unwrap();
        assert_eq!(public_key(&secret), public);
        assert_ne!(secret, public);
    }

    #[test]
    fn ticket_roundtrip_and_signature() {
        let (secret, public) = keypair();
        let ticket =
            HandoffTicket::issue(&secret, ShardId(1), ShardId(2), entity(4), 30, NOW).unwrap();
        assert!(ticket.verify(&public, ShardId(2), NOW + 1).is_ok());
        let bytes = ticket.encode().unwrap();
        let decoded = HandoffTicket::decode(&bytes).unwrap();
        assert_eq!(decoded, ticket);
        assert_eq!(
            decoded.verify(&public, ShardId(3), NOW),
            Err(HandoffError::WrongTarget)
        );
        assert_eq!(
            decoded.verify(&public, ShardId(2), NOW + 31),
            Err(HandoffError::Expired)
        );
    }

    #[test]
    fn tampered_ticket_is_rejected() {
        let (secret, public) = keypair();
        let mut ticket =
            HandoffTicket::issue(&secret, ShardId(1), ShardId(2), entity(4), 30, NOW).unwrap();
        ticket.entity.position[0] = 999.0;
        assert_eq!(
            ticket.verify(&public, ShardId(2), NOW),
            Err(HandoffError::BadSignature)
        );
        let mut ticket =
            HandoffTicket::issue(&secret, ShardId(1), ShardId(2), entity(4), 30, NOW).unwrap();
        ticket.target = ShardId(3);
        assert_eq!(
            ticket.verify(&public, ShardId(3), NOW),
            Err(HandoffError::BadSignature)
        );
    }

    #[test]
    fn another_key_cannot_sign_for_the_source() {
        let (_secret, public) = keypair();
        let other = [9u8; 32];
        let ticket =
            HandoffTicket::issue(&other, ShardId(1), ShardId(2), entity(4), 30, NOW).unwrap();
        assert_eq!(
            ticket.verify(&public, ShardId(2), NOW),
            Err(HandoffError::BadSignature)
        );
    }

    #[test]
    fn a_ticket_cannot_be_issued_for_the_same_shard() {
        let (secret, _public) = keypair();
        assert_eq!(
            HandoffTicket::issue(&secret, ShardId(1), ShardId(1), entity(4), 30, NOW),
            Err(HandoffError::WrongTarget)
        );
    }

    #[test]
    fn cross_shard_authority_moves_only_on_commit() {
        let (secret, public) = keypair();
        let source_id = ShardId(1);
        let target_id = ShardId(2);
        let mut source = HandoffManager::new(source_id);
        let mut target = HandoffManager::new(target_id);
        let state = entity(7);
        source.hold(state.clone()).unwrap();

        let (ticket, guard) = source
            .prepare_export(state.clone(), target_id, &secret, 30, NOW)
            .unwrap();
        assert_eq!(guard.player_id, 7);
        // Source keeps authority while it prepares.
        assert!(source.holds(7));
        assert!(!target.holds(7));
        assert!(!target.is_committed(7));

        let imported = target
            .accept_import(ticket.clone(), &public, NOW + 1)
            .unwrap();
        assert_eq!(imported, state);
        // Staged, not authoritative.
        assert!(target.is_pending(7));
        assert!(!target.holds(7));
        assert_eq!((source.holds(7), target.holds(7)), (true, false));

        let moved = target.commit(7).unwrap();
        assert_eq!(moved, state);
        assert!(target.is_committed(7));
        // The source still holds until it observes the commit and releases.
        assert!(source.holds(7));
        source.release(7);
        assert!(!source.holds(7));
        assert!(!source.is_exporting(7));
        assert_eq!((source.holds(7), target.holds(7)), (false, true));
    }

    #[test]
    fn duplicate_import_is_rejected() {
        let (secret, public) = keypair();
        let mut source = HandoffManager::new(ShardId(1));
        let mut target = HandoffManager::new(ShardId(2));
        source.hold(entity(7)).unwrap();
        let (ticket, _guard) = source
            .prepare_export(entity(7), ShardId(2), &secret, 30, NOW)
            .unwrap();
        target.accept_import(ticket.clone(), &public, NOW).unwrap();
        assert_eq!(
            target.accept_import(ticket, &public, NOW),
            Err(HandoffError::Duplicate)
        );
        assert!(target.duplicate(7));
    }

    #[test]
    fn abort_leaves_the_source_authoritative() {
        let (secret, public) = keypair();
        let mut source = HandoffManager::new(ShardId(1));
        let mut target = HandoffManager::new(ShardId(2));
        source.hold(entity(7)).unwrap();
        let (ticket, _guard) = source
            .prepare_export(entity(7), ShardId(2), &secret, 30, NOW)
            .unwrap();
        target.accept_import(ticket, &public, NOW).unwrap();
        assert!(target.abort(7));
        assert!(!target.is_pending(7));
        assert!(!target.holds(7));
        assert!(source.holds(7));
        assert!(!target.duplicate(7));
        assert!(source.abort(7));
        assert!(!source.is_exporting(7));
        assert!(source.holds(7));
    }

    #[test]
    fn a_bad_ticket_never_stages_an_entity() {
        let (secret, public) = keypair();
        let mut source = HandoffManager::new(ShardId(1));
        let mut target = HandoffManager::new(ShardId(2));
        source.hold(entity(7)).unwrap();
        let (mut ticket, _guard) = source
            .prepare_export(entity(7), ShardId(2), &secret, 30, NOW)
            .unwrap();
        ticket.entity.name = "Mallory".into();
        assert_eq!(
            target.accept_import(ticket, &public, NOW),
            Err(HandoffError::BadSignature)
        );
        assert!(!target.duplicate(7));
    }
}
