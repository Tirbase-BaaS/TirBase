// SPDX-License-Identifier: AGPL-3.0-only

//! Generic integration delivery wiring for the gateway (NS-3).
//!
//! Owns a [`DeliveryEngine`] over a single configured connector and persists
//! its outbox/dead-letter state to SQLite so pending work survives a restart.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use tirbase_integrations::connector::{Connector, DeliveryOutcome, IntegrationEvent};
use tirbase_integrations::engine::DeliveryEngine;
use tirbase_integrations::outbox::{DeadLetter, Outbox, OutboxRecord};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedState {
    records: Vec<OutboxRecord>,
    dead_letters: Vec<DeadLetter>,
    next_seq: u64,
}

pub struct IntegrationService {
    db_path: PathBuf,
    engine: Mutex<DeliveryEngine>,
}

impl IntegrationService {
    pub fn new(connector: Box<dyn Connector>, db_path: PathBuf) -> Self {
        let engine = load_engine(connector, &db_path);
        Self {
            db_path,
            engine: Mutex::new(engine),
        }
    }

    pub fn submit(&self, event: &IntegrationEvent, now_est: i64) -> Result<u64, String> {
        let mut engine = self.engine.lock().map_err(|e| e.to_string())?;
        let outcome = engine.submit(event, now_est).map_err(|e| e.to_string())?;
        drop(engine);
        self.persist()?;
        Ok(outcome.seq())
    }

    pub fn flush(&self, now_est: i64) -> Result<tirbase_integrations::engine::FlushReport, String> {
        let mut engine = self.engine.lock().map_err(|e| e.to_string())?;
        let report = engine.flush(now_est);
        drop(engine);
        self.persist()?;
        Ok(report)
    }

    pub fn outbox_count(&self) -> usize {
        self.engine
            .lock()
            .map(|e| e.outbox().records().len())
            .unwrap_or(0)
    }

    pub fn dead_letter_count(&self) -> usize {
        self.engine
            .lock()
            .map(|e| e.outbox().dead_letters().len())
            .unwrap_or(0)
    }

    pub fn replay(&self, dlq_id: &str, now_est: i64) -> Result<u64, String> {
        let mut engine = self.engine.lock().map_err(|e| e.to_string())?;
        let seq = engine.replay(dlq_id, now_est).map_err(|e| e.to_string())?;
        drop(engine);
        self.persist()?;
        Ok(seq)
    }

    fn persist(&self) -> Result<(), String> {
        let engine = self.engine.lock().map_err(|e| e.to_string())?;
        let outbox = engine.outbox();
        let state = PersistedState {
            records: outbox.records().to_vec(),
            dead_letters: outbox.dead_letters().to_vec(),
            next_seq: outbox.records().last().map(|r| r.seq + 1).unwrap_or(1),
        };
        drop(engine);
        let conn = Connection::open(&self.db_path).map_err(|e| e.to_string())?;
        ensure_schema(&conn)?;
        let json = serde_json::to_string(&state).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO integration_state (key, value) VALUES ('outbox', ?1) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS integration_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )
    .map_err(|e| e.to_string())
}

fn load_engine(connector: Box<dyn Connector>, db_path: &PathBuf) -> DeliveryEngine {
    let conn = match Connection::open(db_path) {
        Ok(c) => c,
        Err(_) => return DeliveryEngine::new(connector),
    };
    let _ = ensure_schema(&conn);
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM integration_state WHERE key='outbox'",
            [],
            |r| r.get(0),
        )
        .ok();
    if let Some(json) = value {
        if let Ok(state) = serde_json::from_str::<PersistedState>(&json) {
            let outbox = Outbox::restore(
                state.records,
                state.dead_letters,
                state.next_seq.max(1),
                tirbase_integrations::outbox::MAX_PENDING,
                tirbase_integrations::outbox::MAX_DEAD_LETTERS,
            );
            return DeliveryEngine::new(connector).with_outbox(outbox);
        }
    }
    DeliveryEngine::new(connector)
}

/// A connector that always succeeds; used when no real connector is configured.
pub struct NoopConnector;

impl Connector for NoopConnector {
    fn name(&self) -> &str {
        "noop"
    }
    fn kind(&self) -> tirbase_integrations::connector::ConnectorKind {
        tirbase_integrations::connector::ConnectorKind::Http
    }
    fn capabilities(&self) -> tirbase_integrations::connector::ConnectorCapabilities {
        tirbase_integrations::connector::ConnectorCapabilities::default()
    }
    fn deliver(
        &self,
        _request: &tirbase_integrations::connector::DeliveryRequest,
    ) -> tirbase_integrations::connector::DeliveryResult {
        tirbase_integrations::connector::DeliveryResult {
            outcome: DeliveryOutcome::Delivered,
            detail: String::new(),
            retry_after_secs: None,
        }
    }
    fn health(&self) -> tirbase_integrations::connector::ConnectorHealth {
        tirbase_integrations::connector::ConnectorHealth {
            healthy: true,
            detail: String::new(),
        }
    }
}

pub fn noop_connector() -> Box<dyn Connector> {
    Box::new(NoopConnector)
}

// SAFETY: IntegrationService is only shared behind an Arc and its interior
// mutability is guarded by a Mutex; the connector is Send+Sync.
unsafe impl Send for IntegrationService {}
unsafe impl Sync for IntegrationService {}
