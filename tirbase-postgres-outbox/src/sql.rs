// SPDX-License-Identifier: Apache-2.0

//! SQL helpers for the customer-owned outbox table.

use crate::config::PostgresOutboxConfig;

/// Create-table statement for the outbox table.
pub fn create_table_sql(config: &PostgresOutboxConfig) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {}.{} (\n  event_id TEXT NOT NULL,\n  event_type TEXT NOT NULL,\n  tenant TEXT NOT NULL,\n  occurred_est BIGINT NOT NULL,\n  idempotency_key TEXT PRIMARY KEY,\n  payload JSONB NOT NULL,\n  created_at TIMESTAMPTZ NOT NULL DEFAULT now()\n);",
        config.pg_schema, config.table
    )
}

/// Idempotent insert statement.
pub fn insert_sql(config: &PostgresOutboxConfig) -> String {
    format!(
        "INSERT INTO {}.{} (event_id, event_type, tenant, occurred_est, idempotency_key, payload)\nVALUES ($1, $2, $3, $4, $5, $6)\nON CONFLICT (idempotency_key) DO NOTHING;",
        config.pg_schema, config.table
    )
}
