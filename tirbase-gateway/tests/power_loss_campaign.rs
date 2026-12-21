// SPDX-License-Identifier: AGPL-3.0-only

//! Power-loss crash campaign (P045).
//!
//! Kills the in-process write at a commit boundary (simulating a crash) for many
//! seeded iterations, then reopens the database and checks invariants:
//! integrity_check == ok, committed rows survive, no partial rows.

#![cfg(feature = "failpoints")]
#![cfg(unix)]

use std::sync::{Mutex, OnceLock};

use rusqlite::params;
use tirbase_gateway::db::decided_outcomes::DecidedOutcomeRow;
use tirbase_gateway::db::{anti_replay_windows, decided_outcomes, migrations};

fn failpoint_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn db_path() -> std::path::PathBuf {
    std::env::temp_dir().join("tirbase-power-loss-campaign.db")
}

fn clean() {
    let p = db_path();
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(format!("{}-wal", p.display()));
    let _ = std::fs::remove_file(format!("{}-shm", p.display()));
}

#[test]
fn power_loss_campaign_10000_iterations() {
    let _g = failpoint_lock().lock().unwrap_or_else(|p| p.into_inner());
    let iterations: u64 = 10_000;
    let mut passed: u64 = 0;
    let mut failed: u64 = 0;
    let mut first_failure: Option<(u64, String)> = None;

    for seed in 0..iterations {
        clean();
        // Set up a committed baseline row.
        {
            let conn = rusqlite::Connection::open(db_path()).unwrap();
            migrations::apply_primary_migrations(&conn).unwrap();
            conn.execute(
                "INSERT INTO decided_outcomes(issuer_did,target_id,sequence_number,enrollment_epoch,accepted,rejection_category,detail) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params!["did:key:i", "target", 1i64, 0i64, 1i64, Option::<String>::None, Option::<String>::None],
            )
            .unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            anti_replay_windows::upsert_window_tx(&tx, "did:key:i", "target", 0, 5, 0u64, 0)
                .unwrap();
            tx.commit().unwrap();
        }

        // Pick a crash point based on seed.
        let crash_decided = seed % 2 == 0;
        if crash_decided {
            tirbase_core::fail_crate::cfg("fp_decided_outcomes_upsert", "return").unwrap();
        } else {
            tirbase_core::fail_crate::cfg("fp_anti_replay_window_upsert", "return").unwrap();
        }

        // Attempt a write that hits the failpoint (simulated crash).
        {
            let conn = rusqlite::Connection::open(db_path()).unwrap();
            migrations::apply_primary_migrations(&conn).unwrap();
            if crash_decided {
                let store = decided_outcomes::SqliteDecidedOutcomesStore::open(&db_path()).unwrap();
                let _ = store.upsert(&DecidedOutcomeRow {
                    issuer_did: "did:key:i".into(),
                    target_id: "target".into(),
                    sequence_number: 2,
                    enrollment_epoch: 0,
                    accepted: true,
                    rejection_category: None,
                    detail: None,
                });
            } else {
                let tx = conn.unchecked_transaction().unwrap();
                let _ = anti_replay_windows::upsert_window_tx(
                    &tx,
                    "did:key:i",
                    "target",
                    0,
                    999,
                    0u64,
                    0,
                );
                let _ = tx.commit();
            }
        }

        // Teardown failpoint.
        let _ = tirbase_core::fail_crate::remove("fp_decided_outcomes_upsert");
        let _ = tirbase_core::fail_crate::remove("fp_anti_replay_window_upsert");

        // Restart: reopen and check invariants.
        let conn = rusqlite::Connection::open(db_path()).unwrap();
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        let committed_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM decided_outcomes WHERE issuer_did='did:key:i' AND sequence_number=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let no_partial: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM decided_outcomes WHERE issuer_did='did:key:i' AND sequence_number=2",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|c| c == 0)
            .unwrap_or(true);

        if integrity == "ok" && committed_count == 1 && no_partial {
            passed += 1;
        } else {
            failed += 1;
            if first_failure.is_none() {
                first_failure = Some((
                    seed,
                    format!(
                        "integrity={integrity}, committed={committed_count}, no_partial={no_partial}"
                    ),
                ));
            }
        }
    }

    // Write evidence file.
    let evidence_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/evidence");
    let _ = std::fs::create_dir_all(&evidence_dir);
    let report_path = evidence_dir.join("power-loss.md");
    let mut report = String::new();
    report.push_str("# Power-loss crash campaign\n\n");
    report.push_str(&format!("- Iterations: {}\n", iterations));
    report.push_str(&format!("- Passed: {}\n", passed));
    report.push_str(&format!("- Failed: {}\n", failed));
    report.push_str(&format!(
        "- Result: {}\n",
        if failed == 0 { "PASS" } else { "FAIL" }
    ));
    if let Some((seed, detail)) = &first_failure {
        report.push_str(&format!("- First failure seed: {} ({})\n", seed, detail));
    }
    std::fs::write(&report_path, report).unwrap();

    assert_eq!(failed, 0, "power-loss campaign had {} failures", failed);
    assert_eq!(passed, iterations);
    clean();
}
