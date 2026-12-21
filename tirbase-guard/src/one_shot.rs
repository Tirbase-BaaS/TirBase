// SPDX-License-Identifier: AGPL-3.0-only

//! One-shot command registry (P019).
//!
//! Declarative state (limits, mission, parameters, firmware version) is checked
//! against the `EnvelopeProfile` and is versioned. One-shot actions (arm,
//! takeoff, land, return-to-launch, mode change) carry an expiry and are
//! single-use: a command is consumed exactly once and expires based on
//! **monotonic** time, never the wall clock.
//!
//! Safety actions (return-to-launch, land) are never blocked by a missing
//! quorum: see [`is_safety_action`] and the Stage 15 exception in `admit.rs`.

use std::collections::BTreeMap;

/// Returns true for safety actions that must never be blocked by a missing
/// quorum (return-to-launch, land).
pub fn is_safety_action(param: &str) -> bool {
    matches!(
        param,
        "rtl" | "return_to_launch" | "return-to-launch" | "land" | "land_immediate"
    )
}

/// A one-shot command record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneShotCommand {
    pub target_id: String,
    pub param: String,
    /// Monotonic time (ms) at issue.
    pub issued_at_mono_ms: u64,
    /// Monotonic time (ms) at expiry.
    pub expiry_mono_ms: u64,
    pub consumed: bool,
}

impl OneShotCommand {
    pub fn new(target_id: String, param: String, now_mono_ms: u64, ttl_ms: u64) -> Self {
        Self {
            target_id,
            param,
            issued_at_mono_ms: now_mono_ms,
            expiry_mono_ms: now_mono_ms.saturating_add(ttl_ms),
            consumed: false,
        }
    }

    pub fn is_expired(&self, now_mono_ms: u64) -> bool {
        now_mono_ms > self.expiry_mono_ms
    }
}

/// Registry of outstanding one-shot commands, keyed by (target, param).
#[derive(Debug, Default, Clone)]
pub struct OneShotRegistry {
    entries: BTreeMap<(String, String), OneShotCommand>,
}

impl OneShotRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a one-shot command. Replaces any expired prior entry; refuses to
    /// overwrite a still-valid unconsumed entry.
    pub fn issue(
        &mut self,
        target_id: String,
        param: String,
        now_mono_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), OneShotError> {
        let key = (target_id.clone(), param.clone());
        if let Some(existing) = self.entries.get(&key) {
            if !existing.consumed && !existing.is_expired(now_mono_ms) {
                return Err(OneShotError::AlreadyArmed);
            }
        }
        self.entries.insert(
            key,
            OneShotCommand::new(target_id, param, now_mono_ms, ttl_ms),
        );
        Ok(())
    }

    /// Consume a one-shot command. Returns Ok only if armed, not expired, and
    /// not already consumed. Marks it consumed (single use).
    pub fn consume(
        &mut self,
        target_id: &str,
        param: &str,
        now_mono_ms: u64,
    ) -> Result<(), OneShotError> {
        let key = (target_id.to_string(), param.to_string());
        let entry = self.entries.get_mut(&key).ok_or(OneShotError::NotArmed)?;
        if entry.consumed {
            return Err(OneShotError::AlreadyConsumed);
        }
        if entry.is_expired(now_mono_ms) {
            return Err(OneShotError::Expired);
        }
        entry.consumed = true;
        Ok(())
    }

    pub fn is_armed(&self, target_id: &str, param: &str, now_mono_ms: u64) -> bool {
        self.entries
            .get(&(target_id.to_string(), param.to_string()))
            .map(|e| !e.consumed && !e.is_expired(now_mono_ms))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneShotError {
    AlreadyArmed,
    NotArmed,
    AlreadyConsumed,
    Expired,
}

impl std::fmt::Display for OneShotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OneShotError::AlreadyArmed => write!(f, "one-shot command already armed"),
            OneShotError::NotArmed => write!(f, "no armed one-shot command"),
            OneShotError::AlreadyConsumed => write!(f, "one-shot command already consumed"),
            OneShotError::Expired => write!(f, "one-shot command expired"),
        }
    }
}

impl std::error::Error for OneShotError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_consume_single_use() {
        let mut reg = OneShotRegistry::new();
        reg.issue("t1".into(), "arm".into(), 100, 1000).unwrap();
        assert!(reg.consume("t1", "arm", 200).is_ok());
        assert!(matches!(
            reg.consume("t1", "arm", 200),
            Err(OneShotError::AlreadyConsumed)
        ));
    }

    #[test]
    fn expiry_uses_monotonic_time() {
        let mut reg = OneShotRegistry::new();
        reg.issue("t1".into(), "takeoff".into(), 100, 50).unwrap();
        // expired by monotonic now
        assert!(matches!(
            reg.consume("t1", "takeoff", 200),
            Err(OneShotError::Expired)
        ));
    }

    #[test]
    fn safety_action_bypasses_quorum() {
        assert!(is_safety_action("rtl"));
        assert!(is_safety_action("land"));
        assert!(!is_safety_action("arm"));
    }
}
