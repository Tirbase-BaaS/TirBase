// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL outbox connector.

use std::sync::Arc;

use tirbase_integrations::connector::{
    Connector, ConnectorCapabilities, ConnectorHealth, ConnectorKind, DeliveryOutcome, DeliveryRequest,
    DeliveryResult, IntegrationEvent,
};

use crate::config::PostgresOutboxConfig;
use crate::sink::{InMemoryOutboxSink, InsertOutcome, OutboxRow, OutboxSink, SinkError};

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

        match self.sink.insert(&row) {
            Ok(InsertOutcome::Inserted) => {
                DeliveryResult::delivered("inserted into postgres outbox")
            }
            Ok(InsertOutcome::Duplicate) => {
                DeliveryResult::duplicate("idempotency key already present")
            }
            Err(error) => DeliveryResult::retryable(error.to_string(), None),
        }
    }

    fn health(&self) -> ConnectorHealth {
        ConnectorHealth::healthy("postgres outbox sink ready")
    }
}

