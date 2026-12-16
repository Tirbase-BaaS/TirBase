// SPDX-License-Identifier: Apache-2.0

//! Reference adapter: deliver TirBase integration events into a customer-owned
//! PostgreSQL transactional outbox table.
//!
//! TirBase does not replace the customer's database. It writes one row per
//! event into an outbox table the customer owns; their application or a relay
//! forwards the row. Idempotency is enforced by a unique `idempotency_key`
//! column, so a retry, restart or dead-letter replay is a duplicate downstream
//! rather than a second record.
//!
//! The connector depends on [`tirbase_integrations`] only. It never links the
//! AGPL runtime. A real deployment supplies an [`OutboxSink`] backed by a
//! PostgreSQL client; tests and examples use [`InMemoryOutboxSink`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod connector;
pub mod sink;
pub mod sql;

pub use config::{ConfigError, PostgresOutboxConfig};
pub use connector::PostgresOutboxConnector;
pub use sink::{InMemoryOutboxSink, InsertOutcome, OutboxRow, OutboxSink, SinkError};

/// Crate version from the manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");