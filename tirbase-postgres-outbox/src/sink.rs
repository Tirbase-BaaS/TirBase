// SPDX-License-Identifier: Apache-2.0

//! Sink abstraction for the outbox table.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// One row written to the outbox table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRow {
    /// Stable event identifier.
    pub event_id: String,
    /// Event type.
    pub event_type: String,
    /// Tenant.
    pub tenant: String,
    /// When the event happened.
    pub occurred_est: i64,
    /// Idempotency key the downstream dedupes on.
    pub idempotency_key: String,
    /// JSON payload.
    pub payload: serde_json::Value,
}

/// Outcome of an insert attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// A new row was inserted.
    Inserted,
    /// The idempotency key already existed; no second row.
    Duplicate,
}

/// Sink error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkError {
    /// Short, secret-free explanation.
    pub detail: String,
}

impl SinkError {
    /// Build an error.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for SinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for SinkError {}

/// Abstraction over the customer's outbox table.
pub trait OutboxSink: Send + Sync {
    /// Insert one row, returning whether it was new.
    fn insert(&self, row: &OutboxRow) -> Result<InsertOutcome, SinkError>;

    /// Number of distinct rows stored.
    fn row_count(&self) -> usize;
}

/// In-memory sink used by tests and examples.
pub struct InMemoryOutboxSink {
    rows: Mutex<BTreeMap<String, OutboxRow>>,
}

impl InMemoryOutboxSink {
    /// Create an empty sink.
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(BTreeMap::new()),
        }
    }
}

impl Default for InMemoryOutboxSink {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboxSink for InMemoryOutboxSink {
    fn insert(&self, row: &OutboxRow) -> Result<InsertOutcome, SinkError> {
        let mut rows = self.rows.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if rows.contains_key(&row.idempotency_key) {
            return Ok(InsertOutcome::Duplicate);
        }
        rows.insert(row.idempotency_key.clone(), row.clone());
        Ok(InsertOutcome::Inserted)
    }

    fn row_count(&self) -> usize {
        self.rows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}