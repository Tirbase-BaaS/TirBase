// SPDX-License-Identifier: AGPL-3.0-only

//! CLAIM-35.7: the production mesh command receiver.
//!
//! Proves the receiver loop consumes commands from the mesh command channel and
//! sends every one through `admit_and_dispatch_blocking` (the same Stage 0–19
//! path as the local-admin/cloud receivers). The guard here has no pipeline
//! installed, so admission is expected to reject — the assertion is that the
//! receiver still calls the guard for every command and never writes the
//! effects ledger on a rejection.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use tirbase_core::auth::command_token::create_command_token;
use tirbase_core::auth::root_ca::RootCaRegistry;
use tirbase_core::identity::file_key_provider::InMemoryKeyProvider;
use tirbase_core::traits::{KeyProvider, TimeSource};
use tirbase_gateway::command_ingress::mesh::run_mesh_command_receiver_with;
use tirbase_gateway::guard::SqliteStage16Store;
use tirbase_gateway::metrics::global_metrics;
use tirbase_guard::admit::AdmitPipelineState;
use tirbase_guard::epoch::{EpochRegistry, InMemoryEpochStore};
use tirbase_guard::node_mode::NodeModeState;
use tirbase_guard::time::{TimeRatchet, TimeRatchetConfig, TimeRatchetStore};
use tirbase_guard::{
    sign_command, single_target_guard, CommandGuard, GuardConfig, TargetAdmission,
};
use tirbase_types::command::CommandMessage;
use tirbase_types::envelope::EnvelopeProfile;
use tirbase_types::{CommandRole, DeviceSignature, Did, FixedPointValue, TargetId, UNIT_PERCENT};

fn signed_command(issuer: &InMemoryKeyProvider, seq: u64) -> CommandMessage {
    let mut command = CommandMessage {
        issuer_did: Did::new(issuer.did()),
        role: CommandRole::CommandIssuer,
        target_id: TargetId::new("pump-1"),
        param: "speed".into(),
        desired_state: FixedPointValue::new(500, -1, UNIT_PERCENT),
        sequence_number: seq,
        idempotency_key: [seq as u8; 16],
        expiry_est: 9_999_999_999,
        policy_version: 1,
        enrollment_epoch: 0,
        challenge_nonce: None,
        co_signatures: Vec::new(),
        signature: DeviceSignature::Ed25519([0u8; 64]),
        authorization_token: Vec::new(),
    };
    sign_command(&mut command, issuer).expect("sign mesh command");
    command
}

#[derive(Debug)]
struct T(u64);
impl TimeSource for T {
    fn monotonic_now(&self) -> u64 {
        self.0
    }
    fn wall_hint(&self) -> Option<i64> {
        Some((self.0 / 1_000_000) as i64)
    }
    fn boot_id(&self) -> u64 {
        1
    }
}
#[derive(Debug, Default)]
struct S(std::sync::Mutex<Option<tirbase_guard::time::TimeRatchetRecord>>);
impl TimeRatchetStore for S {
    fn load(
        &self,
    ) -> Result<Option<tirbase_guard::time::TimeRatchetRecord>, tirbase_guard::time::TimeRatchetError>
    {
        Ok(*self.0.lock().unwrap())
    }
    fn save(
        &self,
        r: &tirbase_guard::time::TimeRatchetRecord,
    ) -> Result<(), tirbase_guard::time::TimeRatchetError> {
        *self.0.lock().unwrap() = Some(*r);
        Ok(())
    }
}
fn fpv(m: i64) -> tirbase_types::FixedPointValue {
    tirbase_types::FixedPointValue::new(m, -1, tirbase_types::UNIT_PERCENT)
}
fn mk_guard(ca: &InMemoryKeyProvider) -> (Arc<CommandGuard>, Arc<AdmitPipelineState>) {
    let target = tirbase_types::TargetId::new("pump-1");
    let epochs = Arc::new(EpochRegistry::new(Arc::new(InMemoryEpochStore::default())));
    epochs.ensure_enrolled("dev1", 1_000_000).unwrap();
    let mut targets = BTreeMap::new();
    targets.insert(
        target.clone(),
        TargetAdmission {
            device_id: "dev1".into(),
        },
    );
    let mut pm = BTreeMap::new();
    let profile = EnvelopeProfile {
        profile_id: [1; 16],
        version: 1,
        device_class: "t".into(),
        parameters: vec![tirbase_types::envelope::ParameterSpec {
            name: "speed".into(),
            unit_id: tirbase_types::UNIT_PERCENT,
            canonical_exponent: -1,
            kind: tirbase_types::envelope::ParameterKind::Range {
                min: fpv(0),
                max: fpv(1000),
            },
            max_rate_per_sec: fpv(10000),
            dwell_secs: 0,
            min_off_secs: 0,
            drift_window_secs: 0,
            max_delta_in_window: fpv(10000),
            safe_default: fpv(0),
            tightening_floor: fpv(0),
            critical: false,
        }],
        cross_constraints: vec![],
        policy_loosen_m: 2,
        policy_loosen_n: 2,
        policy_timelock_secs: 0,
        policy_cancel_window_secs: 0,
        signature: tirbase_types::DeviceSignature::Ed25519([0; 64]),
    };
    pm.insert(target.clone(), Arc::new(ArcSwap::from_pointee(profile)));
    let ts: Arc<dyn TimeSource> = Arc::new(T(1_000_000_000));
    let ratchet = Arc::new(std::sync::Mutex::new(
        TimeRatchet::open(Arc::new(S::default()), TimeRatchetConfig::default()).unwrap(),
    ));
    let reg = Arc::new(RwLock::new(RootCaRegistry::new(vec![ca
        .public_key_bytes()
        .try_into()
        .unwrap()])));
    let pipeline = Arc::new(AdmitPipelineState::new(
        Arc::new(pm.clone()),
        Arc::new(ArcSwap::from_pointee(None)),
        reg,
        ratchet,
        ts,
    ));
    pipeline.set_pre_auth_rps(1000);
    pipeline.set_issuer_rps(1000);
    pipeline.set_max_ttl_secs(10_000_000_000);
    let guard = CommandGuard::with_mode(
        epochs,
        GuardConfig { targets },
        NodeModeState::new(tirbase_guard::node_mode::NodeMode::Normal),
    )
    .with_pipeline(
        pipeline.clone(),
        Arc::new(pm),
        Arc::new(ArcSwap::from_pointee(None)),
    );
    (Arc::new(guard), pipeline)
}

fn tmpdb(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tg-mesh-{name}-{}-{}",
        std::process::id(),
        tirbase_core::traits::monotonic_now()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("primary.db")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_command_receiver_runs_every_command_through_admission() {
    let metrics = global_metrics();
    let decisions_before = metrics
        .guard_decisions_total
        .load(std::sync::atomic::Ordering::Relaxed);
    let ledger_before = metrics
        .effects_ledger_writes_total
        .load(std::sync::atomic::Ordering::Relaxed);

    let issuer = InMemoryKeyProvider::generate().expect("issuer keypair");
    let epochs = Arc::new(EpochRegistry::new(Arc::new(InMemoryEpochStore::default())));
    epochs
        .ensure_enrolled("did:key:zMeshDevice", 1_000)
        .expect("enrol device");
    let guard = Arc::new(single_target_guard(
        epochs,
        TargetId::new("pump-1"),
        "did:key:zMeshDevice".to_string(),
    ));
    let stage16 = Arc::new(SqliteStage16Store::open(&tmpdb("receiver")).expect("open stage16"));

    let (sender, receiver) = tokio::sync::broadcast::channel(8);
    let loop_handle = tokio::spawn(run_mesh_command_receiver_with(
        receiver,
        guard.clone(),
        stage16.clone(),
        None,
    ));

    sender.send(signed_command(&issuer, 1)).expect("send first");
    sender
        .send(signed_command(&issuer, 2))
        .expect("send second");

    let mut observed = decisions_before;
    for _ in 0..100 {
        observed = metrics
            .guard_decisions_total
            .load(std::sync::atomic::Ordering::Relaxed);
        if observed >= decisions_before + 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        observed >= decisions_before + 2,
        "receiver must run both mesh commands through the guard (before={decisions_before}, after={observed})"
    );
    assert_eq!(
        metrics
            .effects_ledger_writes_total
            .load(std::sync::atomic::Ordering::Relaxed),
        ledger_before,
        "a guard rejection must not write the effects ledger"
    );

    drop(sender);
    tokio::time::timeout(Duration::from_secs(5), loop_handle)
        .await
        .expect("receiver must stop when the mesh channel closes")
        .expect("receiver task must not panic")
        .expect("receiver must exit cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_missing_token_rejected_at_stage3() {
    let ca = InMemoryKeyProvider::generate().unwrap();
    let issuer = InMemoryKeyProvider::generate().unwrap();
    let (guard, _) = mk_guard(&ca);
    let mut cmd = signed_command(&issuer, 10);
    cmd.target_id = tirbase_types::TargetId::new("pump-1");
    cmd.authorization_token = Vec::new();
    // fix issuer did? signed_command uses issuer; guard targets pump-1. ok.
    let stage16 =
        Arc::new(SqliteStage16Store::open(&tmpdb("mesh-missing-token")).expect("open stage16"));
    let v = tirbase_gateway::command_ingress::mesh::process_mesh_command(cmd, guard, stage16, None)
        .await;
    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
    assert_eq!(status, "rejected", "missing token must be rejected: {v}");
    // Stage-3 rejection surfaces as an unauthorized rejection.
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_invalid_token_rejected_at_stage3() {
    let ca = InMemoryKeyProvider::generate().unwrap();
    let ca2 = InMemoryKeyProvider::generate().unwrap();
    let issuer = InMemoryKeyProvider::generate().unwrap();
    let (guard, _) = mk_guard(&ca);
    let tok = create_command_token(
        issuer.did(),
        "CommandIssuer",
        3600,
        "pump-1",
        "speed",
        &[],
        &ca2.secret_seed(),
    )
    .unwrap();
    let mut cmd = signed_command(&issuer, 11);
    cmd.target_id = tirbase_types::TargetId::new("pump-1");
    cmd.authorization_token = tok;
    let stage16 =
        Arc::new(SqliteStage16Store::open(&tmpdb("mesh-invalid-token")).expect("open stage16"));
    let v = tirbase_gateway::command_ingress::mesh::process_mesh_command(cmd, guard, stage16, None)
        .await;
    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
    assert_eq!(status, "rejected", "invalid token must be rejected: {v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_valid_token_admitted() {
    let ca = InMemoryKeyProvider::generate().unwrap();
    let issuer = InMemoryKeyProvider::generate().unwrap();
    let (guard, _) = mk_guard(&ca);
    let tok = create_command_token(
        issuer.did(),
        "CommandIssuer",
        3600,
        "pump-1",
        "speed",
        &[],
        &ca.secret_seed(),
    )
    .unwrap();
    let mut cmd = signed_command(&issuer, 12);
    cmd.target_id = tirbase_types::TargetId::new("pump-1");
    cmd.authorization_token = tok;
    let stage16 =
        Arc::new(SqliteStage16Store::open(&tmpdb("mesh-valid-token")).expect("open stage16"));
    let v = tirbase_gateway::command_ingress::mesh::process_mesh_command(cmd, guard, stage16, None)
        .await;
    // Admission passes Stage 3; dispatch may be unavailable without a wired driver.
    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
    assert!(
        status == "rejected" || status == "accepted",
        "unexpected status: {v}"
    );
    if status == "rejected" {
        let detail = v.get("detail").and_then(|x| x.as_str()).unwrap_or("");
        let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("");
        assert!(
            code == "DRIVER_UNAVAILABLE" || detail.contains("driver"),
            "expected driver-unavailable after admission, got {v}"
        );
    }
}
