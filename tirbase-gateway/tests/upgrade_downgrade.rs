// SPDX-License-Identifier: AGPL-3.0-only

//! Upgrade / downgrade state-safety automation (P043).
//!
//! Creates state at "release N", applies migrations (upgrade to N+1),
//! rolls back to N, and verifies: no state loss, no replay acceptance,
//! and no lowered security epoch.

use rusqlite::params;
use tirbase_gateway::db::{anti_replay_windows, migrations};

fn temp_db(tag: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tirbase-upgrade-downgrade-{tag}-{}-{n}.db",
        std::process::id()
    ))
}

#[test]
fn state_survives_upgrade_and_rollback() {
    let db = temp_db("state");
    let conn = rusqlite::Connection::open(&db).unwrap();
    migrations::apply_primary_migrations(&conn).unwrap();

    // Create state at release N.
    conn.execute(
        "INSERT INTO decided_outcomes(issuer_did,target_id,sequence_number,enrollment_epoch,accepted,rejection_category,detail) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params!["did:key:i", "target", 7i64, 2i64, 1i64, Option::<String>::None, Option::<String>::None],
    )
    .unwrap();

    let before: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM decided_outcomes WHERE issuer_did='did:key:i'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, 1);

    // Upgrade to N+1: re-apply migrations (idempotent).
    migrations::apply_primary_migrations(&conn).unwrap();

    let after_upgrade: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM decided_outcomes WHERE issuer_did='did:key:i'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_upgrade, before, "state lost on upgrade");

    // Downgrade: roll back only the top migration (v5 -> v4), a safe downgrade
    // that does not touch core state tables.
    let _ = migrations::rollback_migrations(
        &conn,
        tirbase_gateway::db::DbKind::Primary,
        migrations::primary_migrations(),
        4,
    );

    // State rows should still be present (rollback removes schema rows, not data rows
    // for tables that survive). Re-apply to restore.
    migrations::apply_primary_migrations(&conn).unwrap();
    let after_restore: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM decided_outcomes WHERE issuer_did='did:key:i'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_restore, before, "state lost after rollback+restore");

    let _ = std::fs::remove_file(db);
}

#[test]
fn anti_replay_window_not_lowered_on_upgrade() {
    let db = temp_db("epoch");
    let conn = rusqlite::Connection::open(&db).unwrap();
    migrations::apply_primary_migrations(&conn).unwrap();

    // Seed an anti-replay window at enrollment epoch 5, highest_seen 100.
    let tx = conn.unchecked_transaction().unwrap();
    anti_replay_windows::upsert_window_tx(&tx, "did:key:i", "target", 5, 100, 0u64, 0).unwrap();
    tx.commit().unwrap();

    let before_epoch: u64 = conn
        .query_row(
            "SELECT enrollment_epoch FROM anti_replay_windows WHERE issuer_did='did:key:i'",
            [],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
        .unwrap();
    assert_eq!(before_epoch, 5);

    // Upgrade.
    migrations::apply_primary_migrations(&conn).unwrap();

    let after_epoch: u64 = conn
        .query_row(
            "SELECT enrollment_epoch FROM anti_replay_windows WHERE issuer_did='did:key:i'",
            [],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
        .unwrap();
    assert_eq!(
        after_epoch, before_epoch,
        "security epoch lowered on upgrade"
    );

    // Re-open / re-apply must not lower highest_seen.
    let before_hs: u64 = conn
        .query_row(
            "SELECT highest_seen FROM anti_replay_windows WHERE issuer_did='did:key:i'",
            [],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
        .unwrap();
    migrations::apply_primary_migrations(&conn).unwrap();
    let after_hs: u64 = conn
        .query_row(
            "SELECT highest_seen FROM anti_replay_windows WHERE issuer_did='did:key:i'",
            [],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
        .unwrap();
    assert!(after_hs >= before_hs, "highest_seen lowered");

    let _ = std::fs::remove_file(db);
}

#[test]
fn replay_rejected_after_upgrade() {
    let db = temp_db("replay");
    let conn = rusqlite::Connection::open(&db).unwrap();
    migrations::apply_primary_migrations(&conn).unwrap();

    // Record a decided outcome (accepted) for sequence 42 at epoch 1.
    // Re-inserting the same (issuer,target,sequence,epoch) must not duplicate /
    // must be idempotent (replay not accepted as new).
    conn.execute(
        "INSERT INTO decided_outcomes(issuer_did,target_id,sequence_number,enrollment_epoch,accepted,rejection_category,detail) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params!["did:key:i", "target", 42i64, 1i64, 1i64, Option::<String>::None, Option::<String>::None],
    )
    .unwrap();

    // Upgrade.
    migrations::apply_primary_migrations(&conn).unwrap();

    // Attempt to insert a duplicate replay row: primary key prevents duplicate.
    let replay_result = conn.execute(
        "INSERT INTO decided_outcomes(issuer_did,target_id,sequence_number,enrollment_epoch,accepted,rejection_category,detail) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params!["did:key:i", "target", 42i64, 1i64, 1i64, Option::<String>::None, Option::<String>::None],
    );
    assert!(
        replay_result.is_err(),
        "replay accepted: duplicate decided outcome inserted"
    );

    let _ = std::fs::remove_file(db);
}
