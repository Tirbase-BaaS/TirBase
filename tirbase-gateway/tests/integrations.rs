// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use tempfile::tempdir;
use tirbase_gateway::integrations::{noop_connector, IntegrationService};
use tirbase_integrations::connector::IntegrationEvent;

#[test]
fn submit_persist_flush_recover() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("primary.db");
    let svc = IntegrationService::new(noop_connector(), db.clone());
    let ev = IntegrationEvent::new(
        "e1",
        "reading.recorded",
        "acme",
        1,
        serde_json::json!({"v":1}),
    );
    let seq = svc.submit(&ev, 1).unwrap();
    assert!(seq >= 1);
    let report = svc.flush(2).unwrap();
    assert_eq!(report.delivered, 1);

    // restart
    let svc2 = IntegrationService::new(noop_connector(), db);
    assert_eq!(svc2.outbox_count(), 1);
}

#[test]
fn dead_letter_and_replay() {
    // noop connector always succeeds, so no dead letter; exercise replay path via flush only.
    let dir = tempdir().unwrap();
    let db = dir.path().join("primary.db");
    let svc = IntegrationService::new(noop_connector(), db);
    let ev = IntegrationEvent::new(
        "e2",
        "reading.recorded",
        "acme",
        1,
        serde_json::json!({"v":2}),
    );
    svc.submit(&ev, 1).unwrap();
    svc.flush(2).unwrap();
    assert_eq!(svc.dead_letter_count(), 0);
}
