// SPDX-License-Identifier: AGPL-3.0-only

//! Drop-in backend seam for the sync engine.
//!
//! The sync engine (cloud outbound queue, committed-set idempotency, peer
//! presence, fragment reassembly) currently keeps all of its state in process.
//! That is correct for the offline-first, single-node case, but it prevents two
//! things that operators ask for:
//!
//! 1. **Durability across restarts** — a process crash loses the outbound queue
//!    and the "already committed" set, so Deltas are re-submitted (idempotent,
//!    but wasteful) and in-flight fragments are lost.
//! 2. **Horizontal scale** — two TirBase gateways serving the same tenant cannot
//!    share a committed set or a queue, so one of them re-merges everything the
//!    other already committed.
//!
//! This module defines the `SyncBackend` trait that every piece of sync state
//! goes through, plus `LocalSyncBackend`, the in-memory default that preserves
//! today's behaviour exactly. A Redis-backed implementation lives in the
//! separate `tirbase-sync-redis` crate (optional, feature-gated) and is
//! selected at runtime with:
//!
//! ```text
//! TIRBASE_SYNC_BACKEND=redis
//! TIRBASE_REDIS_URL=redis://host:6379/0
//! ```
//!
//! With the variable unset (or `local`), `LocalSyncBackend` is used and no
//! external service is required — the offline-first contract is unchanged.
//!
//! # Design notes
//!
//! - The trait is **synchronous** because the sync engine is synchronous
//!   (mutex-guarded state, no async runtime on the hot path). A Redis
//!   implementation uses a blocking client; the async variant is a future
//!   evolution tracked in `docs/architecture/sync-engine-redis-kv.md`.
//! - Every method takes `&self`; implementations use interior mutability.
//! - All keys are namespaced by a `tenant` + `scope` so one backend instance
//!   can serve many tenants without key collisions.
//! - Failures are returned as `SyncBackendError`; a `LocalSyncBackend` never
//!   fails. A Redis backend that cannot reach its server returns an error and
//!   the caller decides whether to retry, fall back to local, or surface it.
//!   The default policy (documented in the design doc) is **fail loud, never
//!   silently fall back** — a split-brain committed set is worse than an outage.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Errors returned by a `SyncBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncBackendError {
    /// The backend could not be reached (network, auth, timeout).
    Unavailable(String),
    /// A structural/protocol error (bad key, serialisation failure, …).
    Protocol(String),
    /// The requested operation is not supported by this backend.
    Unsupported(String),
}

impl std::fmt::Display for SyncBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncBackendError::Unavailable(m) => write!(f, "sync backend unavailable: {m}"),
            SyncBackendError::Protocol(m) => write!(f, "sync backend protocol error: {m}"),
            SyncBackendError::Unsupported(m) => write!(f, "sync backend unsupported: {m}"),
        }
    }
}

impl std::error::Error for SyncBackendError {}

/// A single cloud outbound queue entry, mirrored from `cloud_queue::QueueEntry`
/// so the backend crate does not depend on the full CRDT stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncQueueEntry {
    /// Hex-encoded Delta identifier.
    pub delta_id: String,
    /// Serialised Delta bytes, if present.
    pub delta_bytes: Option<Vec<u8>>,
    /// Hex-encoded causal parent Delta identifiers.
    pub causal_parents: Vec<String>,
    /// True when the Delta was compacted and must be re-fetched before sync.
    pub compacted: bool,
    /// Peer DIDs that hold a durability receipt for this Delta.
    pub receipt_holders: Vec<String>,
    /// True once the Cloud Ledger has acknowledged this Delta.
    pub tier2_durable: bool,
}

/// A fragment of a reassembled Delta, keyed by fragment index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFragment {
    pub fragment_index: u32,
    pub total_fragments: u32,
    pub bytes: Vec<u8>,
}

/// Peer presence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPeerPresence {
    pub did: String,
    /// Unix seconds.
    pub last_seen_unix: u64,
    pub reachable: bool,
}

/// The backend contract. Every sync-state access goes through one of these.
pub trait SyncBackend: Send + Sync {
    /// Stable, human-readable name for diagnostics ("local", "redis", …).
    fn name(&self) -> &'static str;

    // ── Idempotency / committed set ──────────────────────────────────────

    /// Returns `true` if `delta_id` has already been committed.
    fn is_committed(&self, tenant: &str, delta_id: &str) -> Result<bool, SyncBackendError>;

    /// Records `delta_id` as committed. Idempotent: calling twice is a no-op.
    fn mark_committed(&self, tenant: &str, delta_id: &str) -> Result<(), SyncBackendError>;

    /// All committed Delta ids for a tenant (for diagnostics / reconciliation).
    fn committed_ids(&self, tenant: &str) -> Result<Vec<String>, SyncBackendError>;

    // ── Outbound queue ───────────────────────────────────────────────────

    /// Enqueue a Delta for cloud sync. Returns `Ok(())` on success.
    fn enqueue(&self, tenant: &str, entry: SyncQueueEntry) -> Result<(), SyncBackendError>;

    /// Remove a Delta from the queue after a per-Delta ack.
    fn acknowledge(&self, tenant: &str, delta_id: &str) -> Result<(), SyncBackendError>;

    /// Return up to `limit` queued entries in causal (insertion) order.
    fn pending_batch(
        &self,
        tenant: &str,
        limit: usize,
    ) -> Result<Vec<SyncQueueEntry>, SyncBackendError>;

    /// Number of Deltas currently queued for a tenant.
    fn queue_depth(&self, tenant: &str) -> Result<usize, SyncBackendError>;

    // ── Peer presence ────────────────────────────────────────────────────

    fn record_presence(
        &self,
        tenant: &str,
        presence: SyncPeerPresence,
    ) -> Result<(), SyncBackendError>;

    fn live_peers(
        &self,
        tenant: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<Vec<SyncPeerPresence>, SyncBackendError>;

    // ── Fragment reassembly ───────────────────────────────────────────────

    fn store_fragment(
        &self,
        tenant: &str,
        delta_id: &str,
        fragment: SyncFragment,
    ) -> Result<(), SyncBackendError>;

    /// Take (remove and return) all fragments collected so far for a Delta.
    fn take_fragments(
        &self,
        tenant: &str,
        delta_id: &str,
    ) -> Result<Vec<SyncFragment>, SyncBackendError>;
}

/// The default, in-process backend. Preserves today's single-node behaviour and
/// requires no external service.
#[derive(Default)]
pub struct LocalSyncBackend {
    inner: Arc<Mutex<LocalState>>,
}

#[derive(Default)]
struct LocalState {
    committed: HashMap<String, BTreeSet<String>>,
    queues: HashMap<String, VecDeque<SyncQueueEntry>>,
    presence: HashMap<String, HashMap<String, SyncPeerPresence>>,
    fragments: HashMap<String, HashMap<String, Vec<SyncFragment>>>,
}

impl LocalSyncBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SyncBackend for LocalSyncBackend {
    fn name(&self) -> &'static str {
        "local"
    }

    fn is_committed(&self, tenant: &str, delta_id: &str) -> Result<bool, SyncBackendError> {
        let state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        Ok(state
            .committed
            .get(tenant)
            .map(|set| set.contains(delta_id))
            .unwrap_or(false))
    }

    fn mark_committed(&self, tenant: &str, delta_id: &str) -> Result<(), SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        state
            .committed
            .entry(tenant.to_string())
            .or_default()
            .insert(delta_id.to_string());
        Ok(())
    }

    fn committed_ids(&self, tenant: &str) -> Result<Vec<String>, SyncBackendError> {
        let state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        Ok(state
            .committed
            .get(tenant)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default())
    }

    fn enqueue(&self, tenant: &str, entry: SyncQueueEntry) -> Result<(), SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        let queue = state.queues.entry(tenant.to_string()).or_default();
        // Idempotent enqueue: a Delta already queued is not duplicated.
        if queue.iter().any(|e| e.delta_id == entry.delta_id) {
            return Ok(());
        }
        queue.push_back(entry);
        Ok(())
    }

    fn acknowledge(&self, tenant: &str, delta_id: &str) -> Result<(), SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        if let Some(queue) = state.queues.get_mut(tenant) {
            queue.retain(|e| e.delta_id != delta_id);
        }
        Ok(())
    }

    fn pending_batch(
        &self,
        tenant: &str,
        limit: usize,
    ) -> Result<Vec<SyncQueueEntry>, SyncBackendError> {
        let state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        let queue = state.queues.get(tenant).cloned().unwrap_or_default();
        Ok(queue.into_iter().take(limit).collect())
    }

    fn queue_depth(&self, tenant: &str) -> Result<usize, SyncBackendError> {
        let state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        Ok(state.queues.get(tenant).map(|q| q.len()).unwrap_or(0))
    }

    fn record_presence(
        &self,
        tenant: &str,
        presence: SyncPeerPresence,
    ) -> Result<(), SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        state
            .presence
            .entry(tenant.to_string())
            .or_default()
            .insert(presence.did.clone(), presence);
        Ok(())
    }

    fn live_peers(
        &self,
        tenant: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<Vec<SyncPeerPresence>, SyncBackendError> {
        let state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        let cutoff = now_unix.saturating_sub(ttl_secs);
        Ok(state
            .presence
            .get(tenant)
            .map(|m| {
                m.values()
                    .filter(|p| p.reachable && p.last_seen_unix >= cutoff)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }

    fn store_fragment(
        &self,
        tenant: &str,
        delta_id: &str,
        fragment: SyncFragment,
    ) -> Result<(), SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        state
            .fragments
            .entry(tenant.to_string())
            .or_default()
            .entry(delta_id.to_string())
            .or_default()
            .push(fragment);
        Ok(())
    }

    fn take_fragments(
        &self,
        tenant: &str,
        delta_id: &str,
    ) -> Result<Vec<SyncFragment>, SyncBackendError> {
        let mut state = self
            .inner
            .lock()
            .expect("local sync backend mutex poisoned");
        Ok(state
            .fragments
            .get_mut(tenant)
            .and_then(|m| m.remove(delta_id))
            .unwrap_or_default())
    }
}

/// Select a backend from the environment.
///
/// Returns `LocalSyncBackend` unless `TIRBASE_SYNC_BACKEND=redis` is set, in
/// which case the caller must construct the Redis backend from
/// `TIRBASE_REDIS_URL` (the Redis crate is optional and not linked here).
pub fn backend_from_env() -> Box<dyn SyncBackend> {
    match std::env::var("TIRBASE_SYNC_BACKEND").as_deref() {
        Ok("redis") => {
            // The Redis implementation lives in tirbase-sync-redis. This crate
            // intentionally does not depend on it, so the operator must wire it
            // in at the application boundary. Falling back to local here would
            // hide a misconfiguration, so we panic instead.
            panic!(
                "TIRBASE_SYNC_BACKEND=redis requested but no Redis backend is wired; \
                 enable the tirbase-sync-redis crate and call its constructor"
            )
        }
        _ => Box::new(LocalSyncBackend::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_backend_round_trips_committed_set() {
        let backend = LocalSyncBackend::new();
        assert!(!backend.is_committed("t", "d1").unwrap());
        backend.mark_committed("t", "d1").unwrap();
        assert!(backend.is_committed("t", "d1").unwrap());
        assert_eq!(backend.committed_ids("t").unwrap(), vec!["d1".to_string()]);
    }

    #[test]
    fn local_backend_queue_is_idempotent_and_ackable() {
        let backend = LocalSyncBackend::new();
        let entry = SyncQueueEntry {
            delta_id: "d1".into(),
            delta_bytes: Some(vec![1, 2, 3]),
            causal_parents: vec![],
            compacted: false,
            receipt_holders: vec![],
            tier2_durable: false,
        };
        backend.enqueue("t", entry.clone()).unwrap();
        backend.enqueue("t", entry).unwrap();
        assert_eq!(backend.queue_depth("t").unwrap(), 1);
        let batch = backend.pending_batch("t", 10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].delta_id, "d1");
        backend.acknowledge("t", "d1").unwrap();
        assert_eq!(backend.queue_depth("t").unwrap(), 0);
    }

    #[test]
    fn local_backend_presence_and_fragments() {
        let backend = LocalSyncBackend::new();
        backend
            .record_presence(
                "t",
                SyncPeerPresence {
                    did: "did:peer:1".into(),
                    last_seen_unix: 100,
                    reachable: true,
                },
            )
            .unwrap();
        let peers = backend.live_peers("t", 105, 10).unwrap();
        assert_eq!(peers.len(), 1);
        backend
            .store_fragment(
                "t",
                "d1",
                SyncFragment {
                    fragment_index: 0,
                    total_fragments: 2,
                    bytes: vec![9],
                },
            )
            .unwrap();
        let frags = backend.take_fragments("t", "d1").unwrap();
        assert_eq!(frags.len(), 1);
        assert!(backend.take_fragments("t", "d1").unwrap().is_empty());
    }

    #[test]
    fn tenants_are_isolated() {
        let backend = LocalSyncBackend::new();
        backend.mark_committed("a", "d1").unwrap();
        assert!(!backend.is_committed("b", "d1").unwrap());
    }
}
