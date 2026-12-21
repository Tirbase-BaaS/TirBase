// SPDX-License-Identifier: AGPL-3.0-only

//! Scenario S36 — Partitioned device revocation bound (P024).
//!
//! A holder is revoked on the connected side of a partition while a device is
//! cut off. The isolated device cannot receive the revocation delta, so it keeps
//! accepting commands until its authenticated credential lease expires — and no
//! later. The bound is the lease TTL measured in authenticated (`now_est`)
//! time; wall-clock rollback must not extend it.

use std::sync::Arc;

use super::common::{FixedTimeSource, MemoryRatchetStore};
use tirbase_guard::time::{TimeRatchet, TimeRatchetConfig, TimeRatchetRecord, TimeRatchetStore};

const BASE_WALL: i64 = 1_800_000_000;

fn record(wall_secs: i64, mono_secs: u64, boot_id: u64) -> TimeRatchetRecord {
    TimeRatchetRecord {
        last_beacon_time: wall_secs,
        mono_at_beacon: mono_secs.saturating_mul(1_000_000),
        persisted_floor: wall_secs,
        beacon_boot_id: boot_id,
        updated_at_mono: mono_secs.saturating_mul(1_000_000),
    }
}

fn open_with(record: TimeRatchetRecord) -> (TimeRatchet, Arc<MemoryRatchetStore>) {
    let store = Arc::new(MemoryRatchetStore::default());
    store.save(&record).expect("seed ratchet record");
    let ratchet =
        TimeRatchet::open(store.clone(), TimeRatchetConfig::default()).expect("open time ratchet");
    (ratchet, store)
}

/// S36 — revoked-elsewhere holder, partitioned device stops accepting by lease
/// expiry and no later.
pub fn run_s36(seed: u64) -> Result<(), String> {
    let clock = FixedTimeSource::new(1, BASE_WALL, 1_000);
    let (ratchet, _) = open_with(record(BASE_WALL, 1_000, 1));
    let lease_ttl = 30 + (seed % 10) as i64;
    let lease_expiry = ratchet.now_est(&clock) + lease_ttl;

    // Before expiry: the isolated device still accepts (revocation not received).
    if ratchet.is_expired(lease_expiry, &clock) {
        return Err("S36 FAIL: fresh lease reported expired".to_string());
    }

    // At the expiry boundary the device must have stopped accepting no later
    // than expiry + 1 authenticated second.
    clock.advance_secs(lease_ttl + 1);
    if !ratchet.is_expired(lease_expiry, &clock) {
        return Err("S36 FAIL: lease did not expire after TTL".to_string());
    }

    // Wall-clock rollback must not extend the bound (no later).
    clock.set_wall_secs(BASE_WALL - 86_400);
    if !ratchet.is_expired(lease_expiry, &clock) {
        return Err("S36 FAIL: wall-clock rollback extended the lease".to_string());
    }
    if ratchet.now_est(&clock) <= lease_expiry {
        return Err("S36 FAIL: now_est followed the manipulated wall clock".to_string());
    }

    // Reconnection applies pending deltas but the expired lease stays expired.
    clock.set_wall_secs(BASE_WALL + 100_000);
    if !ratchet.is_expired(lease_expiry, &clock) {
        return Err("S36 FAIL: lease resurrected after reconnection".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s36_partitioned_revocation_bound() {
        run_s36(1).expect("S36");
    }
}
