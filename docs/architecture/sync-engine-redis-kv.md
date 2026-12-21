# Sync engine — Redis/KV backend for drop-in deployment

**Status:** design proposal + trait seam landed (`tirbase-core/src/durability/sync_backend.rs`).
**Scope:** make the sync engine *drop-in* for cloud and multi-instance deployments
without breaking the offline-first, single-node contract. Redis is the first
backend; the seam is generic enough for Valkey, KeyDB, or any KV store.

## 1. Problem

Today the sync engine keeps all of its state in process:

| State | Where it lives | Lost on restart? | Shared across instances? |
| --- | --- | --- | --- |
| Committed-set (idempotency) | `CloudLedger.committed: HashSet` | yes | no |
| Outbound queue (100k cap) | `CloudOutboundQueue` in `DurabilitySubsystem` | yes | no |
| Peer presence | mesh discovery (in memory) | yes | no |
| Fragment reassembly | `ReassemblyBuffer` | yes | no |
| Receipt holders | `QueueEntry.receipt_holders` | yes | no |

Consequences:

- A gateway restart re-submits every not-yet-acked Delta (idempotent, but it
  floods the cloud ledger and wastes bandwidth on a flaky link).
- A gateway restart loses in-flight fragments, so a large Delta that was 80%
  reassembled starts over.
- Two gateways serving the same tenant cannot coordinate: each re-merges what
  the other already committed, and the second instance's outbound queue
  duplicates the first's.
- Operators who already run Redis (for sessions, rate limits, presence) cannot
  reuse it; TirBase insists on being the only stateful component.

## 2. Goals and non-goals

## Goals

- G1. A single environment switch selects the backend: `TIRBASE_SYNC_BACKEND=local&#124;redis`.
- G2. Default is `local`; no external service is required; offline-first unchanged.
- G3. The Redis backend is optional and lives in a separate crate
  (`tirbase-sync-redis`) so the open AGPL core never gains a hard dependency on
  a specific client.
- G4. Fail loud: if Redis is configured but unreachable, the sync engine
  returns an error. It never silently falls back to local (a split-brain
  committed set is worse than an outage).
- G5. Multi-tenant safe: one backend instance serves many tenants without key
  collisions.
- G6. The local backend reproduces today's behaviour byte-for-byte (no
  regression, no new latency on the hot path beyond a mutex).

## Non-goals

- N1. Replacing SQLite. The CRDT store, schema and receipts stay in SQLite; only
  sync *coordination* state moves.
- N2. Distributed transactions. Redis is a cache/coordination layer, not a
  second source of truth. The cloud ledger remains authoritative.
- N3. Async rewrite. The sync engine stays synchronous; the Redis client is
  blocking. An async variant is a future evolution.

## 3. Seam: `SyncBackend`

Landed in `tirbase-core/src/durability/sync_backend.rs`. The trait is the single
choke point:

```rust
pub trait SyncBackend: Send + Sync {
    fn name(&self) -> &'static str;
    // idempotency
    fn is_committed(&self, tenant, delta_id) -> Result<bool, SyncBackendError>;
    fn mark_committed(&self, tenant, delta_id) -> Result<(), SyncBackendError>;
    fn committed_ids(&self, tenant) -> Result<Vec<String>, SyncBackendError>;
    // outbound queue
    fn enqueue(&self, tenant, entry) -> Result<(), SyncBackendError>;
    fn acknowledge(&self, tenant, delta_id) -> Result<(), SyncBackendError>;
    fn pending_batch(&self, tenant, limit) -> Result<Vec<SyncQueueEntry>, SyncBackendError>;
    fn queue_depth(&self, tenant) -> Result<usize, SyncBackendError>;
    // presence
    fn record_presence(&self, tenant, presence) -> Result<(), SyncBackendError>;
    fn live_peers(&self, tenant, now_unix, ttl_secs) -> Result<Vec<SyncPeerPresence>, SyncBackendError>;
    // fragments
    fn store_fragment(&self, tenant, delta_id, fragment) -> Result<(), SyncBackendError>;
    fn take_fragments(&self, tenant, delta_id) -> Result<Vec<SyncFragment>, SyncBackendError>;
}
```text

`LocalSyncBackend` implements it with `Arc<Mutex<LocalState>>` and reproduces the
current in-memory semantics, including idempotent enqueue and tenant isolation.

`backend_from_env()` returns `LocalSyncBackend` unless
`TIRBASE_SYNC_BACKEND=redis`, in which case it panics with a clear message — the
Redis crate is intentionally not a dependency of the core, so the application
boundary must construct it and inject it. This keeps the dependency graph honest.

## 4. Redis data model

Keys are namespaced `tirbase:{tenant}:{scope}:{id}`. All values are small JSON
or, for hot paths, raw bytes. TTLs are set per key class.

| State | Redis structure | Key | TTL |
| --- | --- | --- | --- |
| Committed set | `SISMEMBER`/`SADD` on a set | `tirbase:{tenant}:committed` | none (persistent) |
| Committed list (diagnostics) | `SMEMBERS` | same set | none |
| Outbound queue | `LIST` (FIFO via `RPUSH`/`LPOP`) + `HASH` for entry bodies | `tirbase:{tenant}:queue` (list of ids), `tirbase:{tenant}:queue:entry:{id}` (hash) | none for entries; 7d for queue list (stale entries swept) |
| Queue depth | `LLEN` | `tirbase:{tenant}:queue` | — |
| Idempotent enqueue | `SETNX` on `tirbase:{tenant}:queued:{delta_id}` | — | 7d |
| Peer presence | `HASH` field per DID, value JSON | `tirbase:{tenant}:presence` | 60s (refreshed on record) |
| Live peers | `HGETALL` filtered by `last_seen >= now - ttl` | same | — |
| Fragments | `LIST` per Delta | `tirbase:{tenant}:frag:{delta_id}` | 1h |
| Take fragments | `LRANGE` + `DEL` (atomic via `MULTI`/`EXEC` or Lua) | same | — |

Notes:

- The committed set is the one piece of state that must never be lost. It is
  written with `SADD` (idempotent) and read with `SISMEMBER` (O(1)). On a
  gateway restart the new process re-hydrates its in-memory view lazily
  (query-on-demand) rather than loading the whole set.
- The outbound queue stores entry bodies in a separate hash so `pending_batch`
  can `LRANGE` ids and `HMGET` bodies in two round trips instead of N.
- Presence uses a short TTL so a crashed gateway's peers disappear within a
  minute without explicit deregistration.
- Fragments are the one structure that benefits most from Redis: a 10 MB Delta
  split into 64 fragments can be reassembled by any instance.

## 5. Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `TIRBASE_SYNC_BACKEND` | `local` | `local` or `redis` |
| `TIRBASE_REDIS_URL` | (none) | `redis://`, `rediss://` (TLS) or `unix://` URL |
| `TIRBASE_REDIS_POOL_SIZE` | `8` | connections per process |
| `TIRBASE_REDIS_KEY_PREFIX` | `tirbase` | global key prefix (for shared clusters) |
| `TIRBASE_REDIS_PRESENCE_TTL_SECS` | `60` | presence TTL |
| `TIRBASE_SYNC_TENANT` | (from runtime) | override the tenant used as the key namespace |

## 6. Migration path

1. **Phase 0 (landed):** `SyncBackend` trait + `LocalSyncBackend` + unit tests.
   No behaviour change; the existing `CloudLedger`/`CloudOutboundQueue` are
   untouched.
2. **Phase 1:** Add an optional `sync_backend: Arc<dyn SyncBackend>` field to
   `DurabilitySubsystem` (default `LocalSyncBackend`), threaded through
   `CoreHandle::init`. Expose `CoreHandle::sync_backend()` for the gateway.
   Still no Redis crate.
3. **Phase 2:** Create `tirbase-sync-redis` (private or public, AGPL) depending
   on `tirbase-core` + `redis` (blocking, with TLS). Implement `SyncBackend`.
   Add a conformance test suite that runs the same tests against both backends.
4. **Phase 3:** Wire `CloudLedger::committed` and `CloudOutboundQueue` to consult
   the backend instead of their in-memory fields. Keep the in-memory fields as
   a write-through cache for the hot read path.
5. **Phase 4:** Wire peer presence and fragment reassembly. This is where the
   multi-instance win lands.
6. **Phase 5:** Operator docs, Helm chart values, and a soak test that kills a
   gateway mid-sync and verifies no data loss.

Each phase is independently shippable and reversible.

## 7. Trade-offs and risks

- **Latency on the hot path.** Every `is_committed` becomes a network round
  trip. Mitigation: keep an in-memory LRU cache in front of the backend with a
  short TTL (e.g. 1s) and invalidate on `mark_committed`. The cache is
  per-process and only affects latency, not correctness.
- **Redis becomes a dependency of availability.** If Redis is down, sync stops.
  This is the operator's choice; the default remains `local`. Document clearly.
- **Offline-first is preserved.** A device with no network still syncs
  peer-to-peer over the mesh; Redis is only consulted by gateways that opt in.
  Devices never talk to Redis.
- **Key eviction.** If Redis evicts keys (maxmemory policy), the committed set
  shrinks and Deltas are re-submitted. Mitigation: configure `noeviction` on
  the sync database, or use a dedicated Redis instance.
- **Multi-tenant isolation.** The tenant is part of every key; a bug that
  omits it is a data leak. The conformance suite includes a cross-tenant
  isolation test that must pass for every backend.

## 8. What is *not* in this proposal

- No change to the CRDT merge semantics, schema hash gate, or signature
  verification. Those are unchanged and remain the source of truth.
- No change to the SQLite store or the receipt protocol.
- No new network listener; Redis is an outbound client connection only.

## 9. Open questions

1. Should the Redis backend be a public crate or sold as part of a commercial
   "cloud gateway" bundle? (Recommendation: public, Apache-2.0, in a separate
   repo so the core stays small.)
2. Should presence TTL be configurable per tenant (e.g. a stadium with 500
   gates wants 30s, a cold chain with 3 nodes wants 300s)? (Recommendation: yes,
   via a per-tenant override in the backend config.)
3. Should fragment reassembly move to Redis Streams instead of lists, for
   better consumer-group semantics? (Recommendation: defer to Phase 4; lists
   are simpler and sufficient for v1.)
