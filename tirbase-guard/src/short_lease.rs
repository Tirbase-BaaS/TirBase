// SPDX-License-Identifier: AGPL-3.0-only

//! Short lease (minutes) that does not trust wall clock or satellite time
//! (P022).
//!
//! The device counts elapsed **monotonic** time since the lease was granted.
//! On reboot it persists a conservative (minimum) remaining time and resumes
//! counting from the reboot's monotonic origin.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortLease {
    /// Monotonic ms at grant (in the current boot).
    pub granted_at_mono_ms: u64,
    /// Total TTL in ms.
    pub ttl_ms: u64,
    /// When restored after a reboot, the conservative remaining ms persisted
    /// from the previous boot. `None` means freshly granted.
    pub restored_remaining_ms: Option<u64>,
}

impl ShortLease {
    pub fn new(granted_at_mono_ms: u64, ttl_ms: u64) -> Self {
        Self {
            granted_at_mono_ms,
            ttl_ms,
            restored_remaining_ms: None,
        }
    }

    /// Restore after reboot using persisted conservative remaining time.
    pub fn restored(granted_at_mono_ms: u64, remaining_ms: u64) -> Self {
        Self {
            granted_at_mono_ms,
            ttl_ms: remaining_ms,
            restored_remaining_ms: Some(remaining_ms),
        }
    }

    /// Elapsed monotonic ms since grant.
    pub fn elapsed_ms(&self, now_mono_ms: u64) -> u64 {
        now_mono_ms.saturating_sub(self.granted_at_mono_ms)
    }

    pub fn is_expired(&self, now_mono_ms: u64) -> bool {
        self.elapsed_ms(now_mono_ms) >= self.ttl_ms
    }

    /// Conservative remaining ms to persist (minimum remaining).
    pub fn persist_remaining_ms(&self, now_mono_ms: u64) -> u64 {
        self.ttl_ms.saturating_sub(self.elapsed_ms(now_mono_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_rolled_back_does_not_extend() {
        // monotonic time ignores wall-clock rollback
        let lease = ShortLease::new(100, 50);
        // monotonic now = 200 -> expired, even if wall clock rolled back
        assert!(lease.is_expired(200));
    }

    #[test]
    fn clock_jumped_forward_expires_sooner_by_monotonic() {
        let lease = ShortLease::new(100, 1000);
        // monotonic advanced; expired only when monotonic elapsed >= ttl
        assert!(!lease.is_expired(200));
        assert!(lease.is_expired(1200));
    }

    #[test]
    fn reboot_mid_lease_survives() {
        let lease = ShortLease::new(0, 1000);
        // persist at mono 400
        let rem = lease.persist_remaining_ms(400);
        assert_eq!(rem, 600);
        // restore after reboot at new mono origin 0 with remaining 600
        let restored = ShortLease::restored(0, rem);
        assert!(!restored.is_expired(100));
        assert!(restored.is_expired(600));
    }

    #[test]
    fn granted_just_before_power_loss_expires() {
        let lease = ShortLease::new(0, 100);
        // persist just before power loss at mono 99 -> remaining 1
        let rem = lease.persist_remaining_ms(99);
        assert_eq!(rem, 1);
        let restored = ShortLease::restored(0, rem);
        // expired almost immediately
        assert!(restored.is_expired(1));
    }
}
