# tirbase-postgres-outbox

Reference adapter for delivering TirBase integration events into a
customer-owned PostgreSQL transactional outbox table. Apache-2.0.

TirBase does not replace the customer database. It writes one row per event
into an outbox table the customer owns; a relay or the application forwards
the row. Idempotency is enforced by a unique `idempotency_key` column, so a
retry, restart or dead-letter replay is a duplicate downstream rather than a
second record.

## Source of truth

`authoritative_source = "external"` (default) means the customer database stays
authoritative; TirBase stores only trust and execution records. Set
`"tirbase"` only when the customer explicitly designates TirBase as
authoritative for the exchanged field.

The contract also carries `conflict_resolution` (alias `merge_rule`) and
`sync_direction`. `conflict_resolution = "keep_authoritative"` defers to the
declared authority; `keep_external`, `keep_tirbase`, `last_write_wins`,
`reject`, and `merge` are also available. `sync_direction` is one of
`tirbase_to_external`, `external_to_tirbase`, or `bidirectional`.

Conflicting updates are never resolved silently: under an external authority
an incoming TirBase update is ignored and the external row is preserved;
under a TirBase authority the incoming update overwrites the stored row.

## SQL

Run `create_table_sql` once, then use `insert_sql` for each delivery. The
insert uses `ON CONFLICT (idempotency_key) DO NOTHING`; a zero affected row
count means the key already existed and the delivery is a duplicate.

## Wiring

```rust
use std::sync::Arc;
use tirbase_integrations::engine::DeliveryEngine;
use tirbase_postgres_outbox::config::PostgresOutboxConfig;
use tirbase_postgres_outbox::connector::PostgresOutboxConnector;

let config = PostgresOutboxConfig::from_toml(include_str!("outbox.toml")).unwrap();
let connector = PostgresOutboxConnector::in_memory(config); // replace with a real sink
let mut engine = DeliveryEngine::new(Box::new(connector));
```text
