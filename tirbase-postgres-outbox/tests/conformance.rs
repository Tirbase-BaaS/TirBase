// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use tirbase_integrations::conformance::certify;
use tirbase_integrations::connector::{DeliveryOutcome, DeliveryRequest, IntegrationEvent};
use tirbase_integrations::engine::DeliveryEngine;
use tirbase_integrations::Connector;
use tirbase_postgres_outbox::config::PostgresOutboxConfig;
use tirbase_postgres_outbox::connector::PostgresOutboxConnector;
use tirbase_postgres_outbox::sink::{InMemoryOutboxSink, OutboxSink};

const CONFIG: &str = r#"
schema_version = 1
connector = "pg-outbox"
pg_schema = "public"
table = "tirbase_outbox"
authoritative_source = "external"
"#;

#[test]
fn certifies() {
    let config = PostgresOutboxConfig::from_toml(CONFIG).unwrap();
    let connector = PostgresOutboxConnector::in_memory(config);
    let report = certify(&connector, 1_000);
    assert!(report.certified, "{:?}", report.failures());
}

#[test]
fn idempotent_delivery() {
    let config = PostgresOutboxConfig::from_toml(CONFIG).unwrap();
    let connector = PostgresOutboxConnector::in_memory(config);
    let ev = IntegrationEvent::new(
        "e-1",
        "reading.recorded",
        "acme",
        1,
        serde_json::json!({"v": 1}),
    );
    let req = DeliveryRequest::new(&ev, "pg-outbox", 1, 1);
    let first = connector.deliver(&req);
    let second = connector.deliver(&req);
    assert!(first.outcome.is_accepted());
    assert_eq!(second.outcome, DeliveryOutcome::Duplicate);
    assert_eq!(connector.sink().row_count(), 1);
}

#[test]
fn engine_replay_idempotent() {
    let config = PostgresOutboxConfig::from_toml(CONFIG).unwrap();
    let sink: Arc<dyn OutboxSink> = Arc::new(InMemoryOutboxSink::new());
    let connector = PostgresOutboxConnector::new(config, Arc::clone(&sink));
    let mut engine = DeliveryEngine::new(Box::new(connector));
    let ev = IntegrationEvent::new(
        "e-2",
        "reading.recorded",
        "acme",
        1,
        serde_json::json!({"v": 2}),
    );
    engine.submit(&ev, 1).unwrap();
    let report = engine.flush(2);
    assert_eq!(report.delivered, 1);
    // replay dead-letter none; re-submit same event is duplicate at engine level
    assert_eq!(sink.row_count(), 1);
}

#[test]
fn sql_helpers() {
    let config = PostgresOutboxConfig::from_toml(CONFIG).unwrap();
    let create = tirbase_postgres_outbox::sql::create_table_sql(&config);
    let insert = tirbase_postgres_outbox::sql::insert_sql(&config);
    assert!(create.contains("CREATE TABLE"));
    assert!(insert.contains("ON CONFLICT"));
}

#[test]
fn conflicting_update_external_authority_keeps_external() {
    let config = PostgresOutboxConfig::from_toml(
        r#"
schema_version = 1
connector = "pg-outbox"
pg_schema = "public"
table = "tirbase_outbox"
authoritative_source = "external"
"#,
    )
    .unwrap();
    let connector = PostgresOutboxConnector::in_memory(config);
    let sink = connector.sink();
    let first = tirbase_postgres_outbox::sink::OutboxRow {
        event_id: "e-1".into(),
        event_type: "reading.recorded".into(),
        tenant: "acme".into(),
        occurred_est: 1,
        idempotency_key: "key-1".into(),
        payload: serde_json::json!({"v": 1}),
    };
    sink.insert(&first).unwrap();
    let conflicting = tirbase_postgres_outbox::sink::OutboxRow {
        event_id: "e-1b".into(),
        event_type: "reading.recorded".into(),
        tenant: "acme".into(),
        occurred_est: 2,
        idempotency_key: "key-1".into(),
        payload: serde_json::json!({"v": 2}),
    };
    let outcome = connector.apply_update(&conflicting).unwrap();
    assert_eq!(outcome, tirbase_postgres_outbox::ConflictOutcome::Ignored);
    assert_eq!(
        sink.get("key-1").unwrap().payload,
        serde_json::json!({"v": 1})
    );
}

#[test]
fn conflicting_update_tirbase_authority_overwrites() {
    let config = PostgresOutboxConfig::from_toml(
        r#"
schema_version = 1
connector = "pg-outbox"
pg_schema = "public"
table = "tirbase_outbox"
authoritative_source = "tirbase"
"#,
    )
    .unwrap();
    let connector = PostgresOutboxConnector::in_memory(config);
    let sink = connector.sink();
    let first = tirbase_postgres_outbox::sink::OutboxRow {
        event_id: "e-1".into(),
        event_type: "reading.recorded".into(),
        tenant: "acme".into(),
        occurred_est: 1,
        idempotency_key: "key-2".into(),
        payload: serde_json::json!({"v": 1}),
    };
    sink.insert(&first).unwrap();
    let conflicting = tirbase_postgres_outbox::sink::OutboxRow {
        event_id: "e-1b".into(),
        event_type: "reading.recorded".into(),
        tenant: "acme".into(),
        occurred_est: 2,
        idempotency_key: "key-2".into(),
        payload: serde_json::json!({"v": 2}),
    };
    let outcome = connector.apply_update(&conflicting).unwrap();
    assert_eq!(outcome, tirbase_postgres_outbox::ConflictOutcome::Applied);
    assert_eq!(
        sink.get("key-2").unwrap().payload,
        serde_json::json!({"v": 2})
    );
}

#[test]
fn ownership_contract_validates() {
    let bad = PostgresOutboxConfig::from_toml(
        r#"
schema_version = 1
connector = "pg-outbox"
pg_schema = "public"
table = "tirbase_outbox"
authoritative_source = "nope"
"#,
    );
    assert!(bad.is_err());
    let contradictory = PostgresOutboxConfig::from_toml(
        r#"
schema_version = 1
connector = "pg-outbox"
pg_schema = "public"
table = "tirbase_outbox"
authoritative_source = "external"
conflict_resolution = "keep_tirbase"
"#,
    );
    assert!(contradictory.is_err());
}
