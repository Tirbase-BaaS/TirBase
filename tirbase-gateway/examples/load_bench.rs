// SPDX-License-Identifier: AGPL-3.0-only

//! Load benchmark: memory, CPU, admission latency, event-log growth for
//! 100 / 1,000 / 10,000 simulated devices. Prints results; writes docs/evidence/load.md.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tirbase_core::auth::command_token::create_command_token;
use tirbase_core::auth::root_ca::RootCaRegistry;
use tirbase_core::events::{ReasonCode, SecurityEvent as Payload, SecurityEventCategory, Severity};
use tirbase_core::identity::file_key_provider::InMemoryKeyProvider;
use tirbase_core::traits::{KeyProvider, SecurityEventSink, TimeSource};
use tirbase_gateway::security_log::SecurityEventLog;
use tirbase_guard::admit::{AdmitContext, AdmitDecision, AdmitPipelineState};
use tirbase_guard::driver_proxy::IngressSource;
use tirbase_guard::epoch::{EpochRegistry, InMemoryEpochStore};
use tirbase_guard::node_mode::NodeModeState;
use tirbase_guard::time::{TimeRatchet, TimeRatchetConfig, TimeRatchetStore};
use tirbase_guard::{sign_command, CommandGuard, GuardConfig, TargetAdmission};
use tirbase_types::command::{CoSignature, CommandMessage};
use tirbase_types::envelope::{
    ConstraintOperator, EnvelopeProfile, LinearConstraint, ParameterKind, ParameterSpec,
};
use tirbase_types::{CommandRole, DeviceSignature, Did, FixedPointValue, TargetId, UNIT_PERCENT};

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

fn fpv(m: i64) -> FixedPointValue {
    FixedPointValue::new(m, -1, UNIT_PERCENT)
}

fn base_profile(critical: bool) -> EnvelopeProfile {
    EnvelopeProfile {
        profile_id: [1; 16],
        version: 1,
        device_class: "t".into(),
        parameters: vec![ParameterSpec {
            name: "speed".into(),
            unit_id: UNIT_PERCENT,
            canonical_exponent: -1,
            kind: ParameterKind::Range {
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
        signature: DeviceSignature::Ed25519([0; 64]),
    }
}

fn mk(
    ca: &InMemoryKeyProvider,
    issuer: &InMemoryKeyProvider,
    profile: EnvelopeProfile,
) -> (CommandGuard, Arc<AdmitPipelineState>) {
    let target = TargetId::new("pump-1");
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
    (guard, pipeline)
}

fn mk_cmd(issuer: &InMemoryKeyProvider, val: i64, epoch: u64, seq: u64) -> CommandMessage {
    let mut cmd = CommandMessage {
        issuer_did: Did::new(issuer.did()),
        role: CommandRole::CommandIssuer,
        target_id: TargetId::new("pump-1"),
        param: "speed".into(),
        desired_state: fpv(val),
        sequence_number: seq,
        idempotency_key: [seq as u8; 16],
        expiry_est: 9_999_999_999,
        policy_version: 1,
        enrollment_epoch: epoch,
        challenge_nonce: None,
        co_signatures: vec![],
        signature: DeviceSignature::Ed25519([0; 64]),
        authorization_token: Vec::new(),
    };
    sign_command(&mut cmd, issuer).unwrap();
    cmd
}

#[cfg(unix)]
fn peak_rss_bytes() -> u64 {
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let raw = usage.ru_maxrss as u64;
    if cfg!(target_os = "macos") {
        raw
    } else {
        raw * 1024
    }
}
#[cfg(unix)]
fn cpu_time_micros() -> u64 {
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    (usage.ru_utime.tv_sec as u64 * 1_000_000 + usage.ru_utime.tv_usec as u64)
        + (usage.ru_stime.tv_sec as u64 * 1_000_000 + usage.ru_stime.tv_usec as u64)
}

fn main() {
    let ca = InMemoryKeyProvider::generate().unwrap();
    let issuer = InMemoryKeyProvider::generate().unwrap();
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

    let sizes = [100u64, 1000, 10000];

    let mut report = String::new();
    report.push_str("# Load measurement\n\n");
    report.push_str("Machine: see below (measured on this host).\n\n");
    // machine info
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    report.push_str(&format!("- OS/arch: {} / {}\n", os, arch));
    // try hostname
    let host = std::process::Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    report.push_str(&format!("- Host: {}\n", host));
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    report.push_str(&format!("- Logical CPUs: {}\n", cpus));
    // memory total
    report.push_str("- Ops per device: 100 (10 for the 10,000-device case)\n\n");

    report.push_str("| devices | admissions | wall (s) | throughput (admits/s) | avg latency (us) | p99 latency (us) | peak RSS (MiB) | RSS delta (MiB) | CPU (s) | event-log size (KiB) |\n");
    report.push_str("|---|---|---|---|---|---|---|---|---|---|\n");

    for &n in &sizes {
        let ops_per_device: u64 = if n >= 10000 { 10 } else { 100 };
        // fresh guard per size
        let (guard, _) = mk(&ca, &issuer, base_profile(false));
        let dir = std::env::temp_dir().join(format!("loadbench-{}", n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let primary = dir.join("primary.db");
        let log = Arc::new(SecurityEventLog::new_persistent(&primary, None, false));
        log.set_rate_limit_enabled(false);

        let baseline_rss = peak_rss_bytes();
        let baseline_cpu = cpu_time_micros();
        let start = Instant::now();

        let mut latencies: Vec<u64> = Vec::with_capacity((n * ops_per_device) as usize);
        let mut seq: u64 = 1;
        for d in 0..n {
            for _ in 0..ops_per_device {
                let cmd = mk_cmd(&issuer, 500, 0, seq);
                let ctx = AdmitContext {
                    ingress: IngressSource::LocalAdmin,
                    source_key: &format!("dev-{}", d),
                    biscuit_token: Some(&tok),
                    now_est_secs: Some(1_000),
                    simulate: true,
                };
                let t0 = Instant::now();
                let _ = guard.simulate(&cmd, &ctx);
                latencies.push(t0.elapsed().as_nanos() as u64 / 1000);
                log.emit(
                    Payload::new(
                        SecurityEventCategory::CommandDecision,
                        Severity::Low,
                        ReasonCode::CommandAccepted,
                    )
                    .with_target(format!("dev-{}", d)),
                );
                seq += 1;
            }
        }
        let wall = start.elapsed();
        let peak_rss = peak_rss_bytes();
        let cpu = cpu_time_micros() - baseline_cpu;

        latencies.sort();
        let avg = latencies.iter().sum::<u64>() / latencies.len() as u64;
        let p99 = latencies[(latencies.len() * 99 / 100).min(latencies.len() - 1)];
        let p50 = latencies[latencies.len() / 2];
        let throughput = (n * ops_per_device) as f64 / wall.as_secs_f64();

        // event log size
        let log_size = std::fs::metadata(&primary).map(|m| m.len()).unwrap_or(0);

        let row = format!(
            "| {} | {} | {:.3} | {:.0} | {} | {} | {:.1} | {:.1} | {:.3} | {:.1} |\n",
            n,
            n * ops_per_device,
            wall.as_secs_f64(),
            throughput,
            avg,
            p99,
            peak_rss as f64 / (1024.0 * 1024.0),
            (peak_rss as i64 - baseline_rss as i64) as f64 / (1024.0 * 1024.0),
            cpu as f64 / 1_000_000.0,
            log_size as f64 / 1024.0,
        );
        print!("{}", row);
        report.push_str(&row);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // write evidence file
    let out_path = std::path::Path::new("../docs/evidence/load.md");
    if let Some(parent) = out_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(out_path, report).unwrap();
    println!("Wrote {}", out_path.display());
}
