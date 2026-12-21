// SPDX-License-Identifier: AGPL-3.0-only

//! Per-device exclusive controller lease (P020).
//!
//! Exactly one accepted controller at a time. A handoff names the new holder,
//! the narrower rights it receives, and a monotonically increasing handoff
//! counter. The counter is checked at the device side: the previous holder is
//! rejected after the counter advances, even if its token is still valid.
//!
//! Reuses the monotonic-time concepts from `single_writer_lease`; does not
//! create a competing mechanism. Timing uses monotonic time only.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerLease {
    pub target_id: String,
    pub holder: String,
    pub rights: Vec<String>,
    pub handoff_counter: u64,
    pub expires_mono_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    NotHolder,
    StaleCounter { expected: u64, got: u64 },
    Expired,
    InvalidHandoff,
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeaseError::NotHolder => write!(f, "not the current holder"),
            LeaseError::StaleCounter { expected, got } => {
                write!(f, "stale handoff counter: expected >{expected}, got {got}")
            }
            LeaseError::Expired => write!(f, "lease expired"),
            LeaseError::InvalidHandoff => write!(f, "invalid handoff"),
        }
    }
}

impl std::error::Error for LeaseError {}

#[derive(Debug, Default, Clone)]
pub struct ControllerLeaseRegistry {
    leases: BTreeMap<String, ControllerLease>,
}

impl ControllerLeaseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue or hand off a lease. `counter` must be strictly greater than the
    /// current counter (monotonic). Returns the new lease.
    pub fn handoff(
        &mut self,
        target_id: &str,
        new_holder: &str,
        rights: Vec<String>,
        counter: u64,
        now_mono_ms: u64,
        ttl_ms: u64,
    ) -> Result<ControllerLease, LeaseError> {
        if new_holder.is_empty() || rights.is_empty() {
            return Err(LeaseError::InvalidHandoff);
        }
        if let Some(cur) = self.leases.get(target_id) {
            if counter <= cur.handoff_counter {
                return Err(LeaseError::StaleCounter {
                    expected: cur.handoff_counter,
                    got: counter,
                });
            }
        }
        let lease = ControllerLease {
            target_id: target_id.to_string(),
            holder: new_holder.to_string(),
            rights,
            handoff_counter: counter,
            expires_mono_ms: now_mono_ms.saturating_add(ttl_ms),
        };
        self.leases.insert(target_id.to_string(), lease.clone());
        Ok(lease)
    }

    pub fn current(&self, target_id: &str) -> Option<&ControllerLease> {
        self.leases.get(target_id)
    }

    /// Validate that `holder` with `counter` is the active, non-expired holder.
    pub fn validate_holder(
        &self,
        target_id: &str,
        holder: &str,
        counter: u64,
        now_mono_ms: u64,
    ) -> Result<(), LeaseError> {
        let lease = self.leases.get(target_id).ok_or(LeaseError::NotHolder)?;
        if lease.holder != holder {
            return Err(LeaseError::NotHolder);
        }
        if counter != lease.handoff_counter {
            return Err(LeaseError::StaleCounter {
                expected: lease.handoff_counter,
                got: counter,
            });
        }
        if now_mono_ms > lease.expires_mono_ms {
            return Err(LeaseError::Expired);
        }
        Ok(())
    }

    /// Accept a command from a holder. Old holder rejected after handoff.
    pub fn accept_command(
        &self,
        target_id: &str,
        holder: &str,
        counter: u64,
        now_mono_ms: u64,
    ) -> Result<(), LeaseError> {
        self.validate_holder(target_id, holder, counter, now_mono_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_brain_two_holders_claim() {
        let mut reg = ControllerLeaseRegistry::new();
        reg.handoff("t1", "A", vec!["read".into()], 1, 0, 1000)
            .unwrap();
        // B tries with equal/lower counter -> rejected
        assert!(reg
            .handoff("t1", "B", vec!["read".into()], 1, 0, 1000)
            .is_err());
        // B with higher counter succeeds
        reg.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        assert_eq!(reg.current("t1").unwrap().holder, "B");
    }

    #[test]
    fn replayed_old_handoff_rejected() {
        let mut reg = ControllerLeaseRegistry::new();
        reg.handoff("t1", "A", vec!["read".into()], 1, 0, 1000)
            .unwrap();
        reg.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        // replay old counter 1
        assert!(matches!(
            reg.handoff("t1", "A", vec!["read".into()], 1, 0, 1000),
            Err(LeaseError::StaleCounter { .. })
        ));
    }

    #[test]
    fn handoff_then_restart_rejects_old_holder() {
        let mut reg = ControllerLeaseRegistry::new();
        reg.handoff("t1", "A", vec!["read".into()], 1, 0, 1000)
            .unwrap();
        reg.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        // simulate restart: new registry seeded with persisted counter 2
        let mut reg2 = ControllerLeaseRegistry::new();
        reg2.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        // old holder A with counter 1 rejected
        assert!(reg2.accept_command("t1", "A", 1, 10).is_err());
    }

    #[test]
    fn handoff_during_partition() {
        let mut reg = ControllerLeaseRegistry::new();
        reg.handoff("t1", "A", vec!["read".into(), "write".into()], 1, 0, 1000)
            .unwrap();
        // partition: B gets handoff with higher counter
        reg.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        // after reconnect, A's stale command rejected
        assert!(reg.accept_command("t1", "A", 1, 10).is_err());
        // B accepted
        assert!(reg.accept_command("t1", "B", 2, 10).is_ok());
    }

    #[test]
    fn old_holder_delayed_command_arriving_late() {
        let mut reg = ControllerLeaseRegistry::new();
        reg.handoff("t1", "A", vec!["read".into()], 1, 0, 1000)
            .unwrap();
        reg.handoff("t1", "B", vec!["read".into()], 2, 0, 1000)
            .unwrap();
        // delayed command from A arrives late
        assert!(matches!(
            reg.accept_command("t1", "A", 1, 10),
            Err(LeaseError::NotHolder) | Err(LeaseError::StaleCounter { .. })
        ));
    }
}
