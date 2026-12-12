//! Reliable control transport for cross-shard handoff.
//!
//! The game shard does not put handoff tickets on the lossy UDP game path. A
//! source shard opens a short TCP control connection to a target shard:
//!
//! 1. `Import` carries the signed ticket. The target verifies the source key,
//!    its own shard id and the ticket lifetime, then stages the entity.
//! 2. `Commit` moves authority. The source releases the entity only after it
//!    sees the commit reply. If that reply is lost, `Status` decides.
//! 3. `Status` lets either side check the result.
//!
//! A source can export only an entity it already holds. A local `Hold` request
//! seeds the source manager; a game adapter calls `hold` directly. The listener
//! accepts `Hold` and `Export` only from a loopback peer, so a remote host
//! cannot claim or export an arbitrary entity. The same `export` function is
//! the API a game adapter calls with a real player snapshot.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::handoff::{EntitySnapshot, HandoffManager, HandoffTicket, ShardId};

/// Frame marker for the shard control plane. This is not a game packet.
pub const MAGIC: [u8; 8] = *b"PNETHN01";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HandoffRequest {
    /// Loopback-only: register a local entity as owned by this shard before
    /// an export. In a real shard the game adapter calls `hold` directly.
    Hold(EntitySnapshot),
    /// Verify and stage a signed ticket. Authority stays at the source.
    Import(HandoffTicket),
    /// Move staged authority to this shard.
    Commit { player_id: u64 },
    /// Drop a staged import or a prepared export.
    Abort { player_id: u64 },
    /// Report the local handoff state for one player.
    Status { player_id: u64 },
    /// Loopback-only trigger: sign a ticket and drive Import + Commit against
    /// another shard. A game adapter normally calls `export` directly.
    Export {
        target: ShardId,
        target_addr: SocketAddr,
        entity: EntitySnapshot,
        ttl_secs: u64,
    },
    /// Shard mesh: commit a staged import and give the target the transfer
    /// secret the client will claim its player with, and the ids of the
    /// edge events already applied to the entity (they travel with it, so
    /// the target never applies one twice).
    CommitTransfer {
        player_id: u64,
        secret: [u8; 32],
        recent_events: Vec<u64>,
    },
    /// Shard mesh: a causal edge event for this shard.
    Edge(crate::shard::EdgeEvent),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HandoffReply {
    Held,
    Staged(EntitySnapshot),
    Committed(EntitySnapshot),
    Aborted,
    Status {
        held: bool,
        pending: bool,
        committed: bool,
        exporting: bool,
    },
    Exported {
        released: bool,
        target_held: bool,
        entity: EntitySnapshot,
    },
    Error(String),
    CommittedTransfer(EntitySnapshot),
    EdgeAccepted,
}

/// Called on the target after a commit succeeds. A game shard uses this to
/// place the entity in its world or append an audit record.
pub type CommitHook = std::sync::Arc<dyn Fn(EntitySnapshot) + Send + Sync>;

/// Result of a complete export on the source shard.
#[derive(Clone, Debug)]
pub struct ExportOutcome {
    /// The source dropped its local authority after the target committed.
    pub released: bool,
    /// A follow-up status query confirmed that the target holds the entity.
    pub target_held: bool,
    pub entity: EntitySnapshot,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Send one request on a fresh connection and return one reply.
pub fn request(addr: SocketAddr, request: &HandoffRequest) -> Result<HandoffReply, String> {
    let mut stream = connect(addr)?;
    send_value(&mut stream, request).map_err(|error| format!("send to {addr}: {error}"))?;
    read_reply(&mut stream)
}

/// Prepare a signed export, send it to the target, commit it there and release
/// it locally. If any step before commit fails, the source keeps authority. If
/// the commit reply is lost, a target `Status` query decides whether to release.
pub fn export(
    manager: &mut HandoffManager,
    signing_key: &[u8; 32],
    target: ShardId,
    target_addr: SocketAddr,
    entity: EntitySnapshot,
    ttl_secs: u64,
) -> Result<ExportOutcome, String> {
    let player_id = entity.player_id;
    let (ticket, _guard) = manager
        .prepare_export(entity.clone(), target, signing_key, ttl_secs, now_secs())
        .map_err(|error| error.to_string())?;

    let mut stream = match connect(target_addr) {
        Ok(stream) => stream,
        Err(error) => {
            manager.abort(player_id);
            return Err(error);
        }
    };
    if let Err(error) = send_value(&mut stream, &HandoffRequest::Import(ticket)) {
        abort_remote(target_addr, player_id);
        manager.abort(player_id);
        return Err(format!("send import: {error}"));
    }
    let staged = read_reply(&mut stream);
    match staged {
        Ok(HandoffReply::Staged(_)) => {}
        Ok(HandoffReply::Error(error)) => {
            abort_remote(target_addr, player_id);
            manager.abort(player_id);
            return Err(error);
        }
        Ok(other) => {
            abort_remote(target_addr, player_id);
            manager.abort(player_id);
            return Err(format!("unexpected import reply: {other:?}"));
        }
        Err(error) => {
            abort_remote(target_addr, player_id);
            manager.abort(player_id);
            return Err(error);
        }
    }

    if let Err(error) = send_value(&mut stream, &HandoffRequest::Commit { player_id }) {
        return recover_commit(
            manager,
            target_addr,
            player_id,
            entity,
            format!("send commit: {error}"),
        );
    }
    let committed = read_reply(&mut stream);
    match committed {
        Ok(HandoffReply::Committed(_)) => {
            let _ = manager.release(player_id);
        }
        Ok(HandoffReply::Error(error)) => {
            return recover_commit(manager, target_addr, player_id, entity, error);
        }
        Ok(other) => {
            return recover_commit(
                manager,
                target_addr,
                player_id,
                entity,
                format!("unexpected commit reply: {other:?}"),
            );
        }
        Err(error) => {
            return recover_commit(manager, target_addr, player_id, entity, error);
        }
    }
    drop(stream);

    let target_held = target_holds(target_addr, player_id).unwrap_or(false);
    Ok(ExportOutcome {
        released: !manager.holds(player_id),
        target_held,
        entity,
    })
}

/// Resolve a commit whose reply was lost or rejected. A target status query is
/// the tiebreaker: if the target holds the entity, release the source; if it
/// does not, abort both sides. If status is unknown, keep the source and report
/// the error for operator reconciliation.
fn recover_commit(
    manager: &mut HandoffManager,
    target_addr: SocketAddr,
    player_id: u64,
    entity: EntitySnapshot,
    error: String,
) -> Result<ExportOutcome, String> {
    match target_holds(target_addr, player_id) {
        Some(true) => {
            let _ = manager.release(player_id);
            Ok(ExportOutcome {
                released: !manager.holds(player_id),
                target_held: true,
                entity,
            })
        }
        Some(false) => {
            abort_remote(target_addr, player_id);
            manager.abort(player_id);
            Err(error)
        }
        None => {
            manager.abort(player_id);
            Err(format!("{error}; target status unknown"))
        }
    }
}

fn target_holds(addr: SocketAddr, player_id: u64) -> Option<bool> {
    let status_req = HandoffRequest::Status { player_id };
    for attempt in 0..3 {
        match request(addr, &status_req) {
            Ok(HandoffReply::Status { held, .. }) => return Some(held),
            Ok(other) => {
                tracing::warn!("handoff status reply was {other:?}");
            }
            Err(error) if attempt == 2 => {
                tracing::warn!("handoff status check failed: {error}");
                return None;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    None
}

fn abort_remote(addr: SocketAddr, player_id: u64) {
    if let Err(error) = request(addr, &HandoffRequest::Abort { player_id }) {
        tracing::warn!("handoff abort to {addr} failed: {error}");
    }
}

/// Start the handoff listener on a background thread. A process normally runs
/// one listener next to its game socket.
pub fn start(
    listener: TcpListener,
    manager: HandoffManager,
    signing_key: Option<[u8; 32]>,
    trusted: Vec<(ShardId, [u8; 32])>,
    on_commit: Option<CommitHook>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if let Err(error) = serve(listener, manager, signing_key, trusted, on_commit) {
            tracing::error!("handoff transport stopped: {error}");
        }
    })
}

/// Blocking accept loop. One connection is handled at a time; the control
/// plane is small and its requests are short-lived.
pub fn serve(
    listener: TcpListener,
    mut manager: HandoffManager,
    signing_key: Option<[u8; 32]>,
    trusted: Vec<(ShardId, [u8; 32])>,
    on_commit: Option<CommitHook>,
) -> io::Result<()> {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(error) = handle_connection(
                    stream,
                    &mut manager,
                    signing_key.as_ref(),
                    &trusted,
                    on_commit.as_ref(),
                ) {
                    tracing::warn!("handoff connection failed: {error}");
                }
            }
            Err(error) => tracing::warn!("handoff accept failed: {error}"),
        }
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    manager: &mut HandoffManager,
    signing_key: Option<&[u8; 32]>,
    trusted: &[(ShardId, [u8; 32])],
    on_commit: Option<&CommitHook>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let peer = stream.peer_addr()?;
    let mut staged: Option<u64> = None;

    loop {
        let Some(bytes) = read_frame(&mut stream)? else {
            return Ok(());
        };
        let request: HandoffRequest = bincode::deserialize(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        manager.prune_expired(now_secs());
        let reply = match request {
            HandoffRequest::Hold(entity) => {
                if !peer.ip().is_loopback() {
                    HandoffReply::Error("hold is loopback only".into())
                } else {
                    match manager.hold(entity) {
                        Ok(()) => HandoffReply::Held,
                        Err(error) => HandoffReply::Error(error.to_string()),
                    }
                }
            }
            HandoffRequest::Import(ticket) => {
                let source = trusted
                    .iter()
                    .find(|(shard, _)| *shard == ticket.source)
                    .map(|(_, public)| *public);
                match source {
                    Some(public) => match manager.accept_import(ticket, &public, now_secs()) {
                        Ok(entity) => {
                            staged = Some(entity.player_id);
                            HandoffReply::Staged(entity)
                        }
                        Err(error) => HandoffReply::Error(error.to_string()),
                    },
                    None => HandoffReply::Error("untrusted source shard".into()),
                }
            }
            HandoffRequest::Commit { player_id } => {
                if staged != Some(player_id) {
                    HandoffReply::Error("commit without a staged import".into())
                } else {
                    match manager.commit(player_id) {
                        Ok(entity) => {
                            staged = None;
                            if let Some(hook) = on_commit {
                                hook(entity.clone());
                            }
                            HandoffReply::Committed(entity)
                        }
                        Err(error) => HandoffReply::Error(error.to_string()),
                    }
                }
            }
            HandoffRequest::Abort { player_id } => {
                manager.abort(player_id);
                staged = None;
                HandoffReply::Aborted
            }
            HandoffRequest::Status { player_id } => HandoffReply::Status {
                held: manager.holds(player_id),
                pending: manager.is_pending(player_id),
                committed: manager.is_committed(player_id),
                exporting: manager.is_exporting(player_id),
            },
            HandoffRequest::Export {
                target,
                target_addr,
                entity,
                ttl_secs,
            } => {
                if !peer.ip().is_loopback() {
                    HandoffReply::Error("export is loopback only".into())
                } else if target == manager.shard() {
                    HandoffReply::Error("cannot export to this shard".into())
                } else if let Some(key) = signing_key {
                    match export(manager, key, target, target_addr, entity, ttl_secs) {
                        Ok(outcome) => HandoffReply::Exported {
                            released: outcome.released,
                            target_held: outcome.target_held,
                            entity: outcome.entity,
                        },
                        Err(error) => HandoffReply::Error(error),
                    }
                } else {
                    HandoffReply::Error("no handoff signing key configured".into())
                }
            }
            HandoffRequest::CommitTransfer { .. } | HandoffRequest::Edge(_) => {
                HandoffReply::Error("this listener does not run the shard mesh".into())
            }
        };
        send_value(&mut stream, &reply)?;
    }
}

/// Called by the shard mesh listener: a committed import (with its transfer
/// secret and event log) and an accepted edge event.
pub struct MeshHooks {
    pub on_commit: Box<dyn Fn(EntitySnapshot, [u8; 32], Vec<u64>) + Send + Sync>,
    pub on_edge: Box<dyn Fn(crate::shard::EdgeEvent) + Send + Sync>,
}

/// Concurrent control listener for the shard mesh: one thread per connection
/// and the manager behind a mutex that is never held across network I/O, so
/// two shards exporting to each other at the same moment do not deadlock.
pub fn serve_mesh(
    listener: TcpListener,
    manager: Arc<Mutex<HandoffManager>>,
    trusted: Vec<(ShardId, [u8; 32])>,
    hooks: Arc<MeshHooks>,
) -> std::thread::JoinHandle<()> {
    let trusted = Arc::new(trusted);
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("pnet-mesh-control".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                let stream = match incoming {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::warn!("mesh accept failed: {error}");
                        continue;
                    }
                };
                if active.load(std::sync::atomic::Ordering::Relaxed) >= 128 {
                    tracing::warn!("mesh control: 128 connections busy, refusing one");
                    continue;
                }
                active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let manager = manager.clone();
                let trusted = trusted.clone();
                let hooks = hooks.clone();
                let active = active.clone();
                let _ = std::thread::Builder::new()
                    .name("pnet-mesh-conn".into())
                    .spawn(move || {
                        if let Err(error) = mesh_connection(stream, &manager, &trusted, &hooks) {
                            tracing::debug!("mesh connection ended: {error}");
                        }
                        active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    });
            }
        })
        .expect("spawn mesh listener")
}

fn lock(manager: &Mutex<HandoffManager>) -> std::sync::MutexGuard<'_, HandoffManager> {
    manager
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn mesh_connection(
    mut stream: TcpStream,
    manager: &Mutex<HandoffManager>,
    trusted: &[(ShardId, [u8; 32])],
    hooks: &MeshHooks,
) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let mut staged: Option<u64> = None;
    loop {
        let Some(bytes) = read_frame(&mut stream)? else {
            return Ok(());
        };
        let request: HandoffRequest = bincode::deserialize(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let reply = match request {
            HandoffRequest::Import(ticket) => {
                let source = trusted
                    .iter()
                    .find(|(shard, _)| *shard == ticket.source)
                    .map(|(_, public)| *public);
                match source {
                    Some(public) => {
                        let mut manager = lock(manager);
                        manager.prune_expired(now_secs());
                        match manager.accept_import(ticket, &public, now_secs()) {
                            Ok(entity) => {
                                staged = Some(entity.player_id);
                                HandoffReply::Staged(entity)
                            }
                            Err(error) => HandoffReply::Error(error.to_string()),
                        }
                    }
                    None => HandoffReply::Error("untrusted source shard".into()),
                }
            }
            HandoffRequest::CommitTransfer {
                player_id,
                secret,
                recent_events,
            } => {
                if staged != Some(player_id) {
                    HandoffReply::Error("commit without a staged import".into())
                } else {
                    let committed = lock(manager).commit(player_id);
                    match committed {
                        Ok(entity) => {
                            staged = None;
                            (hooks.on_commit)(entity.clone(), secret, recent_events);
                            HandoffReply::CommittedTransfer(entity)
                        }
                        Err(error) => HandoffReply::Error(error.to_string()),
                    }
                }
            }
            HandoffRequest::Abort { player_id } => {
                lock(manager).abort(player_id);
                staged = None;
                HandoffReply::Aborted
            }
            HandoffRequest::Status { player_id } => {
                let manager = lock(manager);
                HandoffReply::Status {
                    held: manager.holds(player_id),
                    pending: manager.is_pending(player_id),
                    committed: manager.is_committed(player_id),
                    exporting: manager.is_exporting(player_id),
                }
            }
            HandoffRequest::Edge(event) => {
                (hooks.on_edge)(event);
                HandoffReply::EdgeAccepted
            }
            HandoffRequest::Hold(_)
            | HandoffRequest::Commit { .. }
            | HandoffRequest::Export { .. } => {
                HandoffReply::Error("not served on the shard mesh".into())
            }
        };
        send_value(&mut stream, &reply)?;
    }
}

/// Two-phase export over the mesh, without holding the manager across I/O.
/// Before the commit the source keeps authority and aborts both sides on any
/// failure; after a lost commit reply a status query decides.
pub fn export_transfer(
    manager: &Mutex<HandoffManager>,
    signing_key: &[u8; 32],
    target: ShardId,
    target_addr: SocketAddr,
    entity: EntitySnapshot,
    secret: [u8; 32],
    recent_events: Vec<u64>,
    ttl_secs: u64,
) -> Result<ExportOutcome, String> {
    let player_id = entity.player_id;
    let (ticket, _guard) = lock(manager)
        .prepare_export(entity.clone(), target, signing_key, ttl_secs, now_secs())
        .map_err(|error| error.to_string())?;
    let fail = |error: String, remote: bool| -> Result<ExportOutcome, String> {
        if remote {
            abort_remote(target_addr, player_id);
        }
        lock(manager).abort(player_id);
        Err(error)
    };
    let mut stream = match connect(target_addr) {
        Ok(stream) => stream,
        Err(error) => return fail(error, false),
    };
    if let Err(error) = send_value(&mut stream, &HandoffRequest::Import(ticket)) {
        return fail(format!("send import: {error}"), true);
    }
    match read_reply(&mut stream) {
        Ok(HandoffReply::Staged(_)) => {}
        Ok(HandoffReply::Error(error)) => return fail(format!("import refused: {error}"), true),
        Ok(other) => return fail(format!("unexpected import reply: {other:?}"), true),
        Err(error) => return fail(error, true),
    }
    let commit = HandoffRequest::CommitTransfer {
        player_id,
        secret,
        recent_events,
    };
    let committed = match send_value(&mut stream, &commit) {
        Ok(()) => read_reply(&mut stream),
        Err(error) => Err(format!("send commit: {error}")),
    };
    match committed {
        Ok(HandoffReply::CommittedTransfer(_)) => {
            lock(manager).release(player_id);
            Ok(ExportOutcome {
                released: true,
                target_held: true,
                entity,
            })
        }
        other => {
            let error = match other {
                Ok(HandoffReply::Error(error)) => error,
                Ok(reply) => format!("unexpected commit reply: {reply:?}"),
                Err(error) => error,
            };
            match target_holds(target_addr, player_id) {
                Some(true) => {
                    lock(manager).release(player_id);
                    Ok(ExportOutcome {
                        released: true,
                        target_held: true,
                        entity,
                    })
                }
                Some(false) => fail(error, true),
                None => {
                    // Unknown: keep authority here; the target's staged import
                    // expires with the ticket.
                    lock(manager).abort(player_id);
                    Err(format!("{error}; target status unknown"))
                }
            }
        }
    }
}

/// Deliver one edge event to a shard's mesh listener.
pub fn send_edge(addr: SocketAddr, event: &crate::shard::EdgeEvent) -> Result<(), String> {
    match request(addr, &HandoffRequest::Edge(event.clone()))? {
        HandoffReply::EdgeAccepted => Ok(()),
        other => Err(format!("edge not accepted: {other:?}")),
    }
}

fn connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
        .map_err(|error| format!("connect {addr}: {error}"))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|error| format!("set read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|error| format!("set write timeout: {error}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn send_value<T: Serialize>(stream: &mut TcpStream, value: &T) -> io::Result<()> {
    let bytes = bincode::serialize(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handoff frame is out of range",
        ));
    }
    stream.write_all(&MAGIC)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut magic = [0u8; 8];
    match stream.read_exact(&mut magic) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    if magic != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad handoff frame magic",
        ));
    }
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handoff frame length is out of range",
        ));
    }
    let mut bytes = vec![0u8; len];
    stream.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

fn read_reply(stream: &mut TcpStream) -> Result<HandoffReply, String> {
    let Some(bytes) = read_frame(stream).map_err(|error| format!("read reply: {error}"))? else {
        return Err("target closed the handoff connection".into());
    };
    bincode::deserialize(&bytes).map_err(|error| format!("decode reply: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::keygen;

    fn entity() -> EntitySnapshot {
        EntitySnapshot {
            player_id: 7,
            slot: 3,
            name: "handoff-test".into(),
            position: [1.0, 2.0, 3.0],
            yaw: 0.5,
            health: 100,
            character_hash: 42,
            model: 9,
        }
    }

    fn read_request(stream: &mut TcpStream) -> HandoffRequest {
        let bytes = read_frame(stream).expect("frame").expect("request frame");
        bincode::deserialize(&bytes).expect("request decode")
    }

    #[test]
    fn a_lost_commit_reply_is_resolved_by_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (secret, public) = keygen().unwrap();
        let entity = entity();
        let player_id = entity.player_id;
        let target = std::thread::spawn(move || {
            let mut manager = HandoffManager::new(ShardId(2));

            let (mut stream, _) = listener.accept().expect("import connection");
            match read_request(&mut stream) {
                HandoffRequest::Import(ticket) => {
                    let staged = manager
                        .accept_import(ticket, &public, now_secs())
                        .expect("accept import");
                    send_value(&mut stream, &HandoffReply::Staged(staged)).expect("staged reply");
                }
                other => panic!("unexpected request: {other:?}"),
            }

            match read_request(&mut stream) {
                HandoffRequest::Commit { player_id } => {
                    manager.commit(player_id).expect("commit");
                }
                other => panic!("unexpected request: {other:?}"),
            }
            // Close without a commit reply. The source must ask Status.
            drop(stream);

            let (mut stream, _) = listener.accept().expect("status connection");
            match read_request(&mut stream) {
                HandoffRequest::Status { player_id } => {
                    send_value(
                        &mut stream,
                        &HandoffReply::Status {
                            held: manager.holds(player_id),
                            pending: manager.is_pending(player_id),
                            committed: manager.is_committed(player_id),
                            exporting: manager.is_exporting(player_id),
                        },
                    )
                    .expect("status reply");
                }
                other => panic!("unexpected request: {other:?}"),
            }
        });

        let mut source = HandoffManager::new(ShardId(1));
        source.hold(entity.clone()).unwrap();
        let outcome = export(&mut source, &secret, ShardId(2), addr, entity, 30)
            .expect("lost reply must recover through status");
        target.join().expect("target thread");
        assert!(outcome.released);
        assert!(outcome.target_held);
        assert!(!source.holds(player_id));
    }
}
