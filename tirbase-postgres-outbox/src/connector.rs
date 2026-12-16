// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL outbox connector.

use std::sync::Arc;

use tirbase_integrations::connector::{
    Connector, ConnectorCapabilities, ConnectorHealth, ConnectorKind, DeliveryRequest, DeliveryResult,
};

use crate::config::{
    AuthoritativeSource, ConflictResolution, PostgresOutboxConfig,
};
use crate::sink::{InMemoryOutboxSink, InsertOutcome, OutboxRow, OutboxSink, SinkError};

/// Outcome of applying one update under the configured ownership rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictOutcome {
    /// The incoming update was applied (TirBase authority or explicit overwrite).
    Applied,
    /// The key already existed with an identical payload.
    Duplicate,
    /// The incoming update was ignored because the other side is authoritative.
    Ignored,
    /// The incoming update was rejected by the ownership rule.
    Rejected,
    /// The incoming update was merged with the stored value.
    Merged,
}

/// A connector that writes events into a customer-owned PostgreSQL outbox table.
pub struct PostgresOutboxConnector {
    config: PostgresOutboxConfig,
    sink: Arc<dyn OutboxSink>,
}

impl PostgresOutboxConnector {
    /// Build a connector from a config and a sink.
    pub fn new(config: PostgresOutboxConfig, sink: Arc<dyn OutboxSink>) -> Self {
        Self { config, sink }
    }

    /// Build a connector backed by an in-memory sink, for tests and examples.
    pub fn in_memory(config: PostgresOutboxConfig) -> Self {
        Self::new(config, Arc::new(InMemoryOutboxSink::new()))
    }

    /// Access the sink.
    pub fn sink(&self) -> &Arc<dyn OutboxSink> {
        &self.sink
    }

    /// Access the config.
    pub fn config(&self) -> &PostgresOutboxConfig {
        &self.config
    }

    /// Typed authoritative source.
    pub fn authoritative_source(&self) -> AuthoritativeSource {
        self.config.authoritative()
    }

    /// Whether TirBase stores only trust/execution records (boundary declaration).
    pub fn stores_only_trust_and_execution_records(&self) -> bool {
        true
    }

    /// Resolve a conflict between a stored row and an incoming row under the
    /// declared ownership rule. `None` for `existing` means no prior row.
    pub fn resolve_conflict(
        &self,
        existing: Option<&OutboxRow>,
        incoming: &OutboxRow,
    ) -> ConflictOutcome {
        let Some(existing) = existing else {
            return ConflictOutcome::Applied;
        };
        if existing.event_id == incoming.event_id
            && existing.payload == incoming.payload
        {
            return ConflictOutcome::Duplicate;
        }
        match self.config.conflict_resolution {
            ConflictResolution::KeepExternal => ConflictOutcome::Ignored,
            ConflictResolution::KeepTirbase => ConflictOutcome::Applied,
            ConflictResolution::LastWriteWins => ConflictOutcome::Applied,
            ConflictResolution::Reject => ConflictOutcome::Rejected,
            ConflictResolution::Merge => ConflictOutcome::Merged,
            ConflictResolution::KeepAuthoritative => match self.config.authoritative() {
                AuthoritativeSource::External => ConflictOutcome::Ignored,
                AuthoritativeSource::Tirbase => ConflictOutcome::Applied,
            },
        }
    }

    /// Apply one update, honouring the declared ownership rule.
    pub fn apply_update(&self, row: &OutboxRow) -> Result<ConflictOutcome, SinkError> {
        self.apply_conflicting_update(row)
    }

    /// Alias for [`Self::apply_update`].
    pub fn apply_conflicting_update(&self, row: &OutboxRow) -> Result<ConflictOutcome, SinkError> {
        self.handle_conflict(row)
    }

    /// Alias for [`Self::apply_update`].
    pub fn handle_conflict(&self, row: &OutboxRow) -> Result<ConflictOutcome, SinkError> {
        self.resolve_update(row)
    }

    /// Alias for [`Self::apply_update`].
    pub fn resolve_update(&self, row: &OutboxRow) -> Result<ConflictOutcome, SinkError> {
        match self.sink.get(&row.idempotency_key) {
            None => match self.sink.insert(row) {
                Ok(InsertOutcome::Inserted) => Ok(ConflictOutcome::Applied),
                Ok(InsertOutcome::Duplicate) => Ok(ConflictOutcome::Duplicate),
                Err(error) => Err(error),
            },
            Some(existing) => {
                let outcome = self.resolve_conflict(Some(&existing), row);
                match outcome {
                    ConflictOutcome::Applied => {
                        self.sink.update(row)?;
                        Ok(ConflictOutcome::Applied)
                    }
                    ConflictOutcome::Merged => {
                        let mut merged = existing.clone();
                        if let (Some(target), Some(source)) =
                            (merged.payload.as_object_mut(), row.payload.as_object())
                        {
                            for (key, value) in source {
                                target.insert(key.clone(), value.clone());
                            }
                        }
                        self.sink.update(&merged)?;
                        Ok(ConflictOutcome::Merged)
                    }
                    ConflictOutcome::Ignored | ConflictOutcome::Duplicate => Ok(outcome),
                    ConflictOutcome::Rejected => Err(SinkError::new(
                        "conflicting update rejected by ownership rule",
                    )),
                }
            }
        }
    }
}

impl Connector for PostgresOutboxConnector {
    fn name(&self) -> &str {
        &self.config.connector
    }

    fn kind(&self) -> ConnectorKind {
        ConnectorKind::Http
    }

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            idempotent: true,
            auth: vec![tirbase_integrations::connector::AuthKind::None],
            max_payload_bytes: tirbase_integrations::connector::DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }

    fn deliver(&self, request: &DeliveryRequest) -> DeliveryResult {
        // Size check.
        let size = serde_json::to_vec(&request.payload).map(|b| b.len()).unwrap_or(0);
        if size > self.capabilities().max_payload_bytes {
            return DeliveryResult::permanent("payload exceeds ceiling");
        }

        let row = OutboxRow {
            event_id: request.event_id.clone(),
            event_type: request.event_type.clone(),
            tenant: request.tenant.clone(),
            occurred_est: request.now_est,
            idempotency_key: request.idempotency_key.clone(),
            payload: request.payload.clone(),
        };

        match self.apply_update(&row) {
            Ok(ConflictOutcome::Applied) => {
                DeliveryResult::delivered("inserted into postgres outbox")
            }
            Ok(ConflictOutcome::Merged) => {
                DeliveryResult::delivered("merged into postgres outbox")
            }
            Ok(ConflictOutcome::Duplicate) | Ok(ConflictOutcome::Ignored) => {
                DeliveryResult::duplicate("idempotency key already present")
            }
            Ok(ConflictOutcome::Rejected) => {
                DeliveryResult::permanent("conflicting update rejected by ownership rule")
            }
            Err(error) => DeliveryResult::retryable(error.to_string(), None),
        }
    }

    fn health(&self) -> ConnectorHealth {
        ConnectorHealth::healthy("postgres outbox sink ready")
    }
}

