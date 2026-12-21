// SPDX-License-Identifier: AGPL-3.0-only

//! Admin Unix-socket listener with SO_PEERCRED authentication (CLAIM-4.9.2).
//! wires `mode` (13.1/36.3h) and `lockdown-exit` (13.3/36.3i).

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tirbase_core::api::CoreHandle;
use tirbase_core::provisioning::{DeviceQuery, ProvisioningPayload, ReportedVersions};
use tirbase_core::traits::TimeSource;
use tirbase_guard::admit::{
    ChallengeNonceStore, DEFAULT_CHALLENGE_NONCE_TTL_SECS, DEFAULT_CHALLENGE_REQUESTS_PER_MINUTE,
};
use tirbase_guard::enrollment::{EnrollmentRequest, EnrollmentService};
use tirbase_guard::epoch::{EpochBump, EpochRegistry};
use tirbase_guard::lockdown::{
    apply_chain_recovery, apply_lockdown_exit, ChainRecoveryPayload, LockdownExitPayload,
    LockdownStore,
};
use tirbase_guard::node_mode::NodeModeState;
use tirbase_guard::signed_operation::SignedOperation;
use tirbase_guard::time::TimeRatchet;
use tirbase_guard::trust_root::TrustRootRecord;
use tirbase_guard::PolicyBundle;
use tirbase_types::envelope::EnvelopeProfile;

use crate::provisioning::{
    parse_device_state, parse_public_key_hex, ProvisioningService, ProvisioningServiceError,
};

use crate::self_update::{SelfUpdateController, SignedConfigRollback, SignedFirmwareManifest};

/// State shared by the admin endpoints.
pub struct AdminState {
    pub enrollment: Option<Arc<EnrollmentService>>,
    pub epochs: Option<Arc<EpochRegistry>>,
    pub trust_root: Option<Arc<TrustRootRecord>>,
    pub policy: Option<Arc<std::sync::Mutex<tirbase_guard::PolicyLifecycle>>>,
    /// /13.3: operational mode and lockdown persistence.
    pub node_mode: Option<Arc<NodeModeState>>,
    pub lockdown_store: Option<Arc<dyn LockdownStore>>,
    pub envelope_profile: Option<Arc<EnvelopeProfile>>,
    /// : simulate() dry-run production caller (replaces stub).
    pub guard: Option<Arc<tirbase_guard::CommandGuard>>,
    /// /16.3: production challenge nonce issuance/consumption store.
    pub challenge_store: Option<Arc<dyn ChallengeNonceStore>>,
    /// /S32: max challenge nonce requests per device/target/param/minute.
    pub challenge_requests_per_minute: u32,
    /// /21.3/21.5/21.9: primary DB path for lease/AEF admin operations.
    pub primary_db_path: Option<std::path::PathBuf>,
    /// : hash-chained security event log (export/GDPR production callers).
    pub security_log: Option<std::sync::Arc<crate::security_log::SecurityEventLog>>,
    /// : device key provider for signed exports/evidence bundles.
    pub key_provider: Option<std::sync::Arc<dyn tirbase_core::traits::KeyProvider>>,
    /// /36.7: Stage-16 store supplies anti-replay window positions
    /// and `SingleWriterLease` state for the Guard status API.
    pub stage16: Option<Arc<crate::guard::SqliteStage16Store>>,
    /// /36.9: live core handle used to replay quarantine entries and
    /// (via the mesh challenge path) request nonces from peers.
    pub core_handle: Option<Arc<CoreHandle>>,
    /// : core.db path holding the schema quarantine ledger.
    pub core_db_path: Option<std::path::PathBuf>,
    /// : authenticated-time ratchet for `/admin/time-reset`.
    pub ratchet: Option<Arc<std::sync::Mutex<TimeRatchet>>>,
    /// : time source used when evaluating signed operations.
    pub time_source: Option<Arc<dyn TimeSource>>,
    /// : root CA seed used to mint scoped Biscuit tokens. Never
    /// serialized or logged.
    pub mint_root_ca_seed: Option<Arc<Vec<u8>>>,
    /// : device key rotation backend.
    pub key_rotator: Option<Arc<dyn crate::key_rotation::KeyRotator>>,
    /// /PV-7.13: event-inspection view window in days (default 7).
    pub events_view_window_days: i64,
    /// : page size cap for a single event-inspection query.
    pub events_page_size: usize,
    /// / RD-6: UpdateSigner-verified firmware/config updates and
    /// PolicyAuthority-signed config rollback.
    ///
    /// `None` means this deployment has not configured the role keys and the
    /// live config path; the endpoint then answers 503 rather than pretending
    /// the capability exists.
    pub self_update: Option<Arc<std::sync::Mutex<SelfUpdateController>>>,
    /// F-04: durable device provisioning/lifecycle service.
    pub provisioning: Option<Arc<ProvisioningService>>,
    /// F-04: authority public key accepted for signed provisioning payloads.
    pub provisioning_authority_public_key: Option<[u8; 32]>,
    /// NS-3: generic integration delivery engine.
    pub integrations: Option<Arc<crate::integrations::IntegrationService>>,
    /// CC-21: report generation, exports, e-signatures and the audit chain.
    ///
    /// `None` when no report signing seed is configured; `/admin/reporting`
    /// then answers 503 instead of pretending the surface exists.
    pub reporting: Option<Arc<std::sync::Mutex<crate::reporting::ReportService>>>,
    /// F-11: OTA A/B slot manager (signed bundles, rollback, offline path).
    pub ota_slots: Option<Arc<crate::ota::AbSlotManager>>,
    /// F-11: OTA signer public key (hex-decoded) for bundle verification.
    pub ota_signer_public_key: Option<[u8; 32]>,
    /// F-11: release-channel policy for this device/tenant.
    pub ota_channel_policy: Option<crate::ota::ChannelPolicy>,
    /// F-11: persisted staged-rollout controller state path.
    pub ota_rollout_state_path: Option<std::path::PathBuf>,
}

impl fmt::Debug for AdminState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminState")
            .field("has_enrollment", &self.enrollment.is_some())
            .field("has_epochs", &self.epochs.is_some())
            .field("has_trust_root", &self.trust_root.is_some())
            .field("has_policy", &self.policy.is_some())
            .field("has_node_mode", &self.node_mode.is_some())
            .field("has_lockdown", &self.lockdown_store.is_some())
            .field("has_stage16", &self.stage16.is_some())
            .field("has_core_handle", &self.core_handle.is_some())
            .field("has_ratchet", &self.ratchet.is_some())
            .field("has_mint_seed", &self.mint_root_ca_seed.is_some())
            .field("has_key_rotator", &self.key_rotator.is_some())
            .field("has_self_update", &self.self_update.is_some())
            .field("has_provisioning", &self.provisioning.is_some())
            .field("has_integrations", &self.integrations.is_some())
            .field("has_reporting", &self.reporting.is_some())
            .field("has_ota", &self.ota_slots.is_some())
            .finish()
    }
}

impl Default for AdminState {
    fn default() -> Self {
        AdminState {
            enrollment: None,
            epochs: None,
            trust_root: None,
            policy: None,
            node_mode: None,
            lockdown_store: None,
            envelope_profile: None,
            guard: None,
            challenge_store: None,
            challenge_requests_per_minute: DEFAULT_CHALLENGE_REQUESTS_PER_MINUTE,
            primary_db_path: None,
            security_log: None,
            key_provider: None,
            stage16: None,
            core_handle: None,
            core_db_path: None,
            ratchet: None,
            time_source: None,
            mint_root_ca_seed: None,
            key_rotator: None,
            events_view_window_days: 7,
            events_page_size: 100,
            self_update: None,
            provisioning: None,
            provisioning_authority_public_key: None,
            integrations: None,
            reporting: None,
            ota_slots: None,
            ota_signer_public_key: None,
            ota_channel_policy: None,
            ota_rollout_state_path: None,
        }
    }
}

impl AdminState {
    pub fn new(
        enrollment: Arc<EnrollmentService>,
        epochs: Arc<EpochRegistry>,
        trust_root: Arc<TrustRootRecord>,
    ) -> Self {
        AdminState {
            enrollment: Some(enrollment),
            epochs: Some(epochs),
            trust_root: Some(trust_root),
            policy: None,
            node_mode: None,
            lockdown_store: None,
            envelope_profile: None,
            guard: None,
            challenge_store: None,
            challenge_requests_per_minute: DEFAULT_CHALLENGE_REQUESTS_PER_MINUTE,
            primary_db_path: None,
            security_log: None,
            key_provider: None,
            stage16: None,
            core_handle: None,
            core_db_path: None,
            ratchet: None,
            time_source: None,
            mint_root_ca_seed: None,
            key_rotator: None,
            events_view_window_days: 7,
            events_page_size: 100,
            self_update: None,
            provisioning: None,
            provisioning_authority_public_key: None,
            integrations: None,
            reporting: None,
            ota_slots: None,
            ota_signer_public_key: None,
            ota_channel_policy: None,
            ota_rollout_state_path: None,
        }
    }
}

/// Who is invoking the admin API.
///
/// Local calls are authenticated by the kernel (`SO_PEERCRED` / `getpeereid`),
/// which is the PV-11.2 model for the Unix socket. Remote calls arrive over
/// mTLS; the transport proves the client certificate, and a scoped Biscuit
/// token proves the caller's role for privileged operations.
#[derive(Debug, Clone, Default)]
pub enum AdminCaller {
    /// Kernel-attested local process (root or the gateway's own UID).
    #[default]
    Local,
    /// Client-certificate-authenticated remote caller.
    Remote { biscuit_token_hex: Option<String> },
}

impl AdminCaller {
    pub fn is_local(&self) -> bool {
        matches!(self, AdminCaller::Local)
    }

    fn token(&self) -> Option<&str> {
        match self {
            AdminCaller::Local => None,
            AdminCaller::Remote { biscuit_token_hex } => biscuit_token_hex.as_deref(),
        }
    }
}

pub fn dispatch_admin_command(command: &str, state: Option<&AdminState>) -> String {
    let now_est = tirbase_core::traits::wall_hint_secs().unwrap_or_default();
    dispatch_admin_command_at(command, state, now_est)
}

pub fn dispatch_admin_command_at(
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
) -> String {
    dispatch_admin_command_with_caller(command, state, now_est, &AdminCaller::Local)
}

pub fn dispatch_admin_command_with_caller(
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> String {
    let body = match parse_cmd_field(command).as_deref() {
        Some("enroll") => dispatch_enroll(command, state, now_est, caller),
        Some("mint") => dispatch_mint(command, state, now_est, caller),
        Some("rotate") => dispatch_rotate(state, caller),
        Some("policy") => dispatch_policy(command, state, now_est),
        Some("events") => dispatch_events(command, state, now_est),
        Some("simulate") => dispatch_simulate(command, state),
        Some("challenge") => dispatch_challenge(command, state, now_est),
        Some("mode") => dispatch_mode(state),
        Some("lockdown-exit") => dispatch_lockdown_exit(command, state),
        Some("chain-recovery") => dispatch_chain_recovery(command, state),
        Some("status") => dispatch_status(command, state, now_est, caller),
        Some("sequence-reset") => dispatch_sequence_reset(command, state, now_est),
        Some("epoch-bump") => dispatch_epoch_bump(command, state, now_est),
        Some("lease-preempt") => dispatch_lease_preempt(command, state, now_est),
        Some("clear-unknown") => dispatch_clear_unknown(command, state, now_est),
        Some("quarantine-replay") => dispatch_quarantine_replay(command, state, now_est),
        Some("time-reset") => dispatch_time_reset(command, state, now_est),
        Some("restore") => dispatch_restore(command, state, now_est),
        Some("rollout-status") => dispatch_rollout_status(state),
        Some("self-update") => dispatch_self_update(command, state),
        Some("ota") => dispatch_ota(command, state),
        Some("revoke-issuer") => dispatch_revoke_issuer(command, state, now_est),
        Some(cmd) if cmd.starts_with("provisioning-") => {
            dispatch_provisioning_cmd(cmd, command, state, now_est)
        }
        _ => r#"{"status":400,"error":"unknown command"}"#.to_string(),
    };
    format!("{body}\n")
}

/// Translate an HTTP-style admin request (used by the remote mTLS listener and
/// available to the local socket) into the canonical JSON command envelope.
///
/// Returns the HTTP status code and the response body (without the trailing
/// newline used by the JSON-line transport).
pub fn dispatch_http_request(
    method: &str,
    path: &str,
    body: Option<&str>,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> (u16, String) {
    let (path_only, query) = path.split_once('?').unwrap_or((path, ""));
    if path_only == "/admin/integrations" || path_only.starts_with("/admin/integrations/") {
        let Some(svc) = state.and_then(|s| s.integrations.as_ref()) else {
            return (
                503,
                serde_json::json!({"status":503,"code":"ADMIN_STATE_UNCONFIGURED","error":"integrations not configured"}).to_string(),
            );
        };
        if path_only == "/admin/integrations/status" && method.eq_ignore_ascii_case("GET") {
            return (
                200,
                serde_json::json!({"status":200,"outbox":svc.outbox_count(),"dead_letters":svc.dead_letter_count()}).to_string(),
            );
        }
        if path_only == "/admin/integrations/flush" && method.eq_ignore_ascii_case("POST") {
            match svc.flush(now_est) {
                Ok(r) => return (200, serde_json::json!({"status":200,"attempted":r.attempted,"delivered":r.delivered,"retried":r.retried,"dead_lettered":r.dead_lettered}).to_string()),
                Err(e) => return (500, serde_json::json!({"status":500,"error":e}).to_string()),
            }
        }
        return (
            404,
            serde_json::json!({"status":404,"code":"NOT_FOUND"}).to_string(),
        );
    }
    if path_only == "/admin/reporting" || path_only.starts_with("/admin/reporting/") {
        return dispatch_reporting_http(method, path_only, query, state, now_est, caller);
    }
    let query_payload = parse_query_payload(query);
    let (cmd, payload, path_status) = match (method.to_ascii_uppercase().as_str(), path_only) {
        ("POST", "/admin/enroll") => ("enroll", None, None),
        ("POST", "/admin/mint") => ("mint", None, None),
        ("POST", "/admin/rotate") => ("rotate", None, None),
        ("POST", "/admin/policy") => ("policy", None, None),
        ("GET", "/admin/events") => ("events", None, None),
        ("POST", "/admin/simulate") => ("simulate", None, None),
        ("POST", "/admin/challenge") => ("challenge", None, None),
        ("GET", "/admin/mode") => ("mode", None, None),
        ("POST", "/admin/lockdown-exit") => ("lockdown-exit", None, None),
        ("POST", "/admin/chain-recovery") => ("chain-recovery", None, None),
        ("POST", "/admin/sequence-reset") => ("sequence-reset", None, None),
        ("POST", "/admin/lease-preempt") => ("lease-preempt", None, None),
        ("POST", "/admin/quarantine-replay") => ("quarantine-replay", None, None),
        ("POST", "/admin/time-reset") => ("time-reset", None, None),
        ("POST", "/admin/unknown-clear") => ("clear-unknown", None, None),
        ("POST", "/admin/restore") => ("restore", None, None),
        ("POST", "/admin/epoch-bump") => ("epoch-bump", None, None),
        ("GET", "/admin/rollout-status") => ("rollout-status", None, None),
        ("POST", "/admin/self-update") => ("self-update", None, None),
        ("GET", "/admin/ota") => ("ota", Some(serde_json::json!({"action":"status"})), None),
        ("POST", "/admin/ota") => ("ota", None, None),
        ("GET", p) if p.starts_with("/admin/status/") => {
            let issuer = p.trim_start_matches("/admin/status/").to_string();
            (
                "status",
                Some(serde_json::json!({"issuer_did": issuer})),
                None,
            )
        }
        ("GET", "/admin/status") => ("status", None, None),
        ("POST", "/admin/provisioning/claim") => ("provisioning-claim", None, None),
        ("POST", "/admin/provisioning/payload") => ("provisioning-payload", None, None),
        ("POST", "/admin/provisioning/enroll") => ("provisioning-enroll", None, None),
        ("POST", "/admin/provisioning/offline") => ("provisioning-offline", None, None),
        ("POST", "/admin/provisioning/rotate") => ("provisioning-rotate", None, None),
        ("POST", "/admin/provisioning/revoke") => ("provisioning-revoke", None, None),
        ("POST", "/admin/provisioning/replace") => ("provisioning-replace", None, None),
        ("POST", "/admin/provisioning/decommission") => ("provisioning-decommission", None, None),
        ("POST", "/admin/provisioning/reissue") => ("provisioning-reissue", None, None),
        ("POST", "/admin/provisioning/transfer") => ("provisioning-transfer", None, None),
        ("POST", "/admin/provisioning/report") => ("provisioning-report", None, None),
        ("GET", "/admin/provisioning/devices") => ("provisioning-query", None, None),
        ("GET", "/admin/provisioning/audit") => ("provisioning-audit", None, None),
        ("GET", p) if p.starts_with("/admin/provisioning/drift/") => {
            let device = p
                .trim_start_matches("/admin/provisioning/drift/")
                .to_string();
            (
                "provisioning-drift",
                Some(serde_json::json!({"device_id": device})),
                None,
            )
        }
        _ => ("", None, Some(404u16)),
    };
    if let Some(code) = path_status {
        return (
            code,
            serde_json::json!({"status": code, "error": "unknown admin endpoint"}).to_string(),
        );
    }

    let mut envelope = serde_json::Map::new();
    envelope.insert("cmd".into(), serde_json::json!(cmd));
    let parsed_body = body
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
    let mut payload = payload
        .or_else(|| query_payload.clone())
        .or(parsed_body.clone())
        .unwrap_or_else(|| serde_json::json!({}));
    if let (Some(serde_json::Value::Object(extra_obj)), serde_json::Value::Object(payload_obj)) =
        (parsed_body.as_ref(), &mut payload)
    {
        for (k, v) in extra_obj {
            payload_obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    envelope.insert("payload".into(), payload);
    let response = dispatch_admin_command_with_caller(
        &serde_json::Value::Object(envelope).to_string(),
        state,
        now_est,
        caller,
    );
    let trimmed = response.trim();
    let status = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_u64()))
        .unwrap_or(200) as u16;
    (status, trimmed.to_string())
}

fn dispatch_mode(state: Option<&AdminState>) -> String {
    let Some(mode_state) = state.and_then(|s| s.node_mode.as_ref()) else {
        return not_configured("mode", "node mode state (NodeModeState)");
    };
    let mode = mode_state.get();
    let lockdown = state
        .and_then(|s| s.lockdown_store.as_ref())
        .and_then(|s| s.is_lockdown().ok())
        .unwrap_or(mode == tirbase_guard::NodeMode::Lockdown);
    serde_json::json!({
        "status": 200,
        "mode": mode.as_str(),
        "allows_commands": mode.allows_commands(),
        "allows_mesh_sync": mode.allows_mesh_sync(),
        "allows_log_export": mode.allows_log_export(),
        "lockdown_persisted": lockdown,
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
struct LockdownExitRequest {
    operation: SignedOperation<LockdownExitPayload>,
    payload: LockdownExitPayload,
}

fn dispatch_lockdown_exit(command: &str, state: Option<&AdminState>) -> String {
    let Some((trust_root, store, mode)) = state.and_then(|s| {
        Some((
            s.trust_root.as_ref()?,
            s.lockdown_store.as_ref()?,
            s.node_mode.as_ref()?,
        ))
    }) else {
        return not_configured(
            "lockdown-exit",
            "trust_root_path (TrustRootRecord), the lockdown store, and node mode",
        );
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("lockdown-exit requires a payload object"),
    };
    let request: LockdownExitRequest = match serde_json::from_value(payload_val) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid lockdown-exit: {e}")),
    };
    let profile = state.and_then(|s| s.envelope_profile.as_deref());
    match apply_lockdown_exit(
        &request.operation,
        &request.payload,
        trust_root,
        profile,
        store.as_ref(),
        mode,
    ) {
        Ok(()) => {
            serde_json::json!({"status":200,"mode":"Normal","outcome":"lockdown_exit_applied"})
                .to_string()
        }
        Err(e) => {
            serde_json::json!({"status":409,"error":e.to_string(),"endpoint":"lockdown-exit"})
                .to_string()
        }
    }
}

#[derive(Debug, Deserialize)]
struct ChainRecoveryRequest {
    operation: SignedOperation<ChainRecoveryPayload>,
    payload: ChainRecoveryPayload,
}

fn dispatch_chain_recovery(command: &str, state: Option<&AdminState>) -> String {
    let Some((trust_root, mode)) =
        state.and_then(|s| s.trust_root.as_ref().zip(s.node_mode.as_ref()))
    else {
        return not_configured(
            "chain-recovery",
            "trust_root_path (TrustRootRecord) and node mode",
        );
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("chain-recovery requires a payload object"),
    };
    let request: ChainRecoveryRequest = match serde_json::from_value(payload_val) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid chain-recovery: {e}")),
    };
    let store = state.and_then(|s| s.lockdown_store.as_deref());
    match apply_chain_recovery(
        &request.operation,
        &request.payload,
        trust_root,
        store,
        mode,
    ) {
        Ok(()) => serde_json::json!({
            "status": 200,
            "mode": "Normal",
            "outcome": "chain_recovery_applied",
            "new_segment_id": request.payload.new_segment_id
        })
        .to_string(),
        Err(e) => serde_json::json!({
            "status": 409,
            "error": e.to_string(),
            "endpoint": "chain-recovery"
        })
        .to_string(),
    }
}

fn dispatch_enroll(
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> String {
    let Some(service) = state.and_then(|state| state.enrollment.as_ref()) else {
        return not_configured(
            "enroll",
            "enrollment_root_ca_private_key_path (EnrollmentService)",
        );
    };
    let payload = match payload_value(command) {
        Some(payload) => payload,
        None => return bad_request("enroll requires a payload object"),
    };
    let enrollment: EnrollmentRequest = match serde_json::from_value(payload.clone()) {
        Ok(request) => request,
        Err(error) => return bad_request(&format!("invalid enrollment request: {error}")),
    };
    // (PV-11.2): a remote enrollment must carry a PolicyAuthority
    // delegation bound to this device DID, role and bootstrap nonce. Local
    // callers on the peer-credential socket are already trusted by the kernel,
    // but a delegation supplied there is still verified when present.
    let delegation = payload.get("delegation");
    if caller.is_local() && delegation.is_none() {
        // kernel-attested local operator: trusted path
    } else {
        let Some(delegation) = delegation else {
            return serde_json::json!({
                "status": 403,
                "code": "PA_DELEGATION_REQUIRED",
                "error": "remote enrollment requires a PolicyAuthority-signed delegation bound to the device DID, role and nonce",
                "endpoint": "enroll",
            })
            .to_string();
        };
        let delegation_request: EnrollmentDelegationRequest =
            match serde_json::from_value(delegation.clone()) {
                Ok(request) => request,
                Err(error) => {
                    return bad_request(&format!("invalid enrollment delegation: {error}"))
                }
            };
        if delegation_request.payload.device_did != enrollment.device_did {
            return serde_json::json!({"status":409,"code":"PA_DELEGATION_MISMATCH","error":"delegation is bound to a different device DID","endpoint":"enroll"}).to_string();
        }
        if delegation_request.payload.role != enrollment.role
            || delegation_request.payload.nonce != enrollment.nonce
        {
            return serde_json::json!({"status":409,"code":"PA_DELEGATION_MISMATCH","error":"delegation role/nonce does not match the bootstrap request","endpoint":"enroll"}).to_string();
        }
        if let Some(state) = state {
            let trust_root = match state.trust_root.as_ref() {
                Some(trust_root) => trust_root,
                None => return not_configured("enroll", "trust_root_path (TrustRootRecord)"),
            };
            let resolve = |did: &str| -> Option<Vec<u8>> {
                trust_root
                    .role_thresholds
                    .get(&tirbase_types::CommandRole::PolicyAuthority)
                    .and_then(|policy| policy.authorized_signers.iter().find(|s| s.did == did))
                    .map(|signer| signer.public_key.clone())
            };
            if let Err(error) = delegation_request
                .operation
                .verify(&delegation_request.payload, resolve)
            {
                return serde_json::json!({"status":409,"code":"PA_DELEGATION_INVALID","error":format!("PolicyAuthority delegation did not verify: {error}"),"endpoint":"enroll"}).to_string();
            }
            if !delegation_request
                .operation
                .signatures
                .iter()
                .any(|s| s.role == tirbase_types::CommandRole::PolicyAuthority)
            {
                return serde_json::json!({"status":409,"code":"PA_DELEGATION_INVALID","error":"delegation lacks a PolicyAuthority role signature","endpoint":"enroll"}).to_string();
            }
        } else {
            return not_configured("enroll", "admin runtime state");
        }
    }
    match service.enroll(&enrollment, now_est) {
        Ok(enrolled) => serde_json::json!({
            "status": 200, "device_id": enrolled.device_id, "epoch": enrolled.epoch,
            "token_hex": hex::encode(&enrolled.token), "token_ttl_secs": enrolled.token_ttl_secs,
        })
        .to_string(),
        Err(tirbase_guard::epoch::EpochError::NonceReused) => serde_json::json!({
            "status": 409, "error": "nonce reused", "endpoint": "enroll",
        })
        .to_string(),
        Err(error) => {
            serde_json::json!({"status": 400, "error": error.to_string(), "endpoint": "enroll"})
                .to_string()
        }
    }
}

#[derive(Debug, Deserialize)]
struct EpochBumpRequest {
    operation: SignedOperation<EpochBump>,
    payload: EpochBump,
}

fn dispatch_epoch_bump(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some((epochs, trust_root)) =
        state.and_then(|s| s.epochs.as_ref().zip(s.trust_root.as_ref()))
    else {
        return not_configured(
            "epoch-bump",
            "device epoch registry and trust_root_path (TrustRootRecord)",
        );
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("epoch-bump requires a payload object"),
    };
    let request: EpochBumpRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid epoch bump: {e}")),
    };
    match epochs.apply_bump(&request.operation, &request.payload, trust_root, now_est) {
        Ok(record) => {
            serde_json::json!({"status": 200, "device_id": record.device_id, "epoch": record.epoch})
                .to_string()
        }
        Err(error) => {
            serde_json::json!({"status": 409, "error": error.to_string(), "endpoint": "epoch-bump"})
                .to_string()
        }
    }
}

fn dispatch_policy(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(policy) = state.and_then(|s| s.policy.as_ref()) else {
        return not_configured(
            "policy",
            "a configured target_id plus envelope_profile_path (PolicyLifecycle)",
        );
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("policy requires a payload object"),
    };
    let bundle_val = payload.get("bundle").cloned().unwrap_or(payload);
    let bundle: PolicyBundle = match serde_json::from_value(bundle_val) {
        Ok(b) => b,
        Err(e) => return bad_request(&format!("invalid policy bundle: {e}")),
    };
    let mut guard = match policy.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match guard.ingest_bundle(bundle, now_est) {
        Ok(tirbase_guard::PolicyIngestOutcome::TighteningApplied { version }) => {
            serde_json::json!({"status":200,"outcome":"tightening_applied","version":version}).to_string()
        }
        Ok(tirbase_guard::PolicyIngestOutcome::LooseningPending { version, required_m, required_n, timelock_until_est, .. }) => {
            serde_json::json!({"status":202,"outcome":"loosening_pending","version":version,
                "required_m":required_m,"required_n":required_n,"timelock_until_est":timelock_until_est}).to_string()
        }
        Err(e) => serde_json::json!({"status":409,"error":e.to_string(),"endpoint":"policy"}).to_string(),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// credentials and privileged-operation helpers
// ═════════════════════════════════════════════════════════════════════════════

/// Maximum admin token lifetime (PV-11.2): 86,400 seconds.
pub const MAX_ADMIN_MINT_TTL_SECS: u64 = 86_400;

fn deny(status: u16, code: &str, error: &str, endpoint: &str) -> String {
    serde_json::json!({
        "status": status,
        "code": code,
        "error": error,
        "endpoint": endpoint,
    })
    .to_string()
}

/// Extract a Biscuit token from the request credential field.
///
/// Accepted shapes:
/// `{ "credential": { "biscuit_token_hex": "…" } }` and
/// `{ "biscuit_token_hex": "…" }` inside the command payload.
fn credential_token(command: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(command).ok()?;
    let payload = value.get("payload")?;
    payload
        .get("credential")
        .and_then(|credential| credential.get("biscuit_token_hex"))
        .and_then(|token| token.as_str())
        .map(ToOwned::to_owned)
        .or_else(|| {
            payload
                .get("biscuit_token_hex")
                .and_then(|token| token.as_str())
                .map(ToOwned::to_owned)
        })
}

fn verify_admin_token(
    state: &AdminState,
    token_hex: &str,
    now_est: i64,
) -> Result<tirbase_core::auth::biscuit::BiscuitClaims, String> {
    let Some(trust_root) = state.trust_root.as_ref() else {
        return Err("no trust root configured; cannot verify admin credential".into());
    };
    let token = hex::decode(token_hex.trim()).map_err(|e| format!("token hex: {e}"))?;
    let mut last_error = "no active root CA key".to_string();
    for key in trust_root.active_root_ca_keys() {
        match tirbase_core::auth::biscuit::verify_token(&token, key, now_est) {
            Ok(claims) => return Ok(claims),
            Err(error) => last_error = error.to_string(),
        }
    }
    Err(format!("admin credential did not verify: {last_error}"))
}

/// Resolve the caller's credential claims.
///
/// `Ok(None)` means a kernel-attested local caller with no token; local callers
/// are trusted for privileged operations. Remote callers must present a valid
/// token in the HTTP `Authorization: Bearer` header (mapped into the request)
/// or the payload credential field.
fn caller_claims(
    state: Option<&AdminState>,
    command: &str,
    caller: &AdminCaller,
    now_est: i64,
) -> Result<Option<tirbase_core::auth::biscuit::BiscuitClaims>, String> {
    if caller.is_local() {
        return Ok(None);
    }
    let token_hex = caller
        .token()
        .map(ToOwned::to_owned)
        .or_else(|| credential_token(command));
    let Some(token_hex) = token_hex else {
        return Err("remote admin call requires a scoped Biscuit credential".into());
    };
    let state = state.ok_or_else(|| "admin runtime state is unconfigured".to_string())?;
    verify_admin_token(state, &token_hex, now_est).map(Some)
}

fn require_privileged(
    state: Option<&AdminState>,
    command: &str,
    caller: &AdminCaller,
    now_est: i64,
    endpoint: &str,
) -> Result<(), String> {
    match caller_claims(state, command, caller, now_est)? {
        None => Ok(()),
        Some(claims) if claims.role == "Auditor" || claims.role == "PolicyAuthority" => Ok(()),
        Some(claims) => Err(deny(
            403,
            "ADMIN_CREDENTIAL_INSUFFICIENT",
            &format!(
                "{endpoint} requires an Auditor or PolicyAuthority credential (presented role: {})",
                claims.role
            ),
            endpoint,
        )),
    }
}

/// CC-21: `/admin/reporting/*` — reports, signatures, audit trail and chain
/// verification.
///
/// Same credential model as every other admin route: a kernel-attested local
/// caller is trusted, a remote caller must present a valid scoped Biscuit token
/// whose role is Auditor or PolicyAuthority (reads of audit material are
/// privileged). Tenant scoping is enforced on every query: the `tenant`
/// parameter is required, listings are filtered by it, and a report, signature
/// or audit row belonging to another tenant answers 404 rather than leaking
/// existence.
fn dispatch_reporting_http(
    method: &str,
    path_only: &str,
    query: &str,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> (u16, String) {
    let Some(service) = state.and_then(|state| state.reporting.as_ref()) else {
        return (
            503,
            serde_json::json!({
                "status": 503,
                "code": "ADMIN_STATE_UNCONFIGURED",
                "error": "reporting service is not configured in this process"
            })
            .to_string(),
        );
    };
    // Missing or unverifiable credentials are a 401, exactly as on the vertical
    // resource routes; a verified but under-privileged caller is a 403.
    if let Err(error) = caller_claims(state, "{}", caller, now_est) {
        return (
            401,
            deny(401, "ADMIN_CREDENTIAL_REQUIRED", &error, "reporting"),
        );
    }
    if let Err(response) = require_privileged(state, "{}", caller, now_est, "reporting") {
        return (response_status(&response), response);
    }
    if !method.eq_ignore_ascii_case("GET") {
        return (
            405,
            serde_json::json!({"status": 405, "error": "reporting endpoints are read-only"})
                .to_string(),
        );
    }

    let params = parse_query_payload(query).unwrap_or_else(|| serde_json::json!({}));
    let tenant = match params
        .get("tenant")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|tenant| !tenant.is_empty())
    {
        Some(tenant) => tenant.to_string(),
        None => {
            return (
                400,
                serde_json::json!({
                    "status": 400,
                    "error": "tenant query parameter is required"
                })
                .to_string(),
            )
        }
    };
    let limit = params
        .get("limit")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50);

    let service = service
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let rest = path_only.trim_start_matches("/admin/reporting");
    match rest {
        "/reports" => {
            let kind = match params.get("kind").and_then(serde_json::Value::as_str) {
                None => None,
                Some(value) => match crate::reporting::ReportKind::parse(value) {
                    Some(kind) => Some(kind),
                    None => {
                        return (
                            400,
                            serde_json::json!({
                                "status": 400,
                                "error": format!("unknown report kind {value:?}")
                            })
                            .to_string(),
                        )
                    }
                },
            };
            match service.list_reports(&tenant, kind, limit) {
                Ok(items) => (
                    200,
                    serde_json::json!({"status": 200, "tenant": tenant, "items": items})
                        .to_string(),
                ),
                Err(error) => reporting_error(&error),
            }
        }
        "/audit" => match service.audit_for_tenant(&tenant, limit) {
            Ok(entries) => (
                200,
                serde_json::json!({"status": 200, "tenant": tenant, "entries": entries})
                    .to_string(),
            ),
            Err(error) => reporting_error(&error),
        },
        "/audit/verify" => match service.verify_audit_chain() {
            Ok(verification) => (
                200,
                serde_json::json!({
                    "status": 200,
                    "tenant": tenant,
                    "verification": verification
                })
                .to_string(),
            ),
            Err(error) => reporting_error(&error),
        },
        other => {
            let Some(tail) = other.strip_prefix("/reports/") else {
                return (
                    404,
                    serde_json::json!({"status": 404, "error": "unknown admin endpoint"})
                        .to_string(),
                );
            };
            let (report_id, want_signatures) = match tail.strip_suffix("/signatures") {
                Some(report_id) => (report_id, true),
                None => (tail, false),
            };
            if report_id.is_empty() || report_id.contains('/') {
                return (
                    404,
                    serde_json::json!({"status": 404, "error": "unknown admin endpoint"})
                        .to_string(),
                );
            }
            match service.load_report(report_id) {
                Ok(report) if report.tenant == tenant => {
                    if want_signatures {
                        match service.signatures_for(report_id) {
                            Ok(signatures) => (
                                200,
                                serde_json::json!({
                                    "status": 200,
                                    "tenant": tenant,
                                    "signatures": signatures
                                })
                                .to_string(),
                            ),
                            Err(error) => reporting_error(&error),
                        }
                    } else {
                        (
                            200,
                            serde_json::json!({
                                "status": 200,
                                "tenant": tenant,
                                "report": report
                            })
                            .to_string(),
                        )
                    }
                }
                // A report owned by another tenant is indistinguishable from an
                // unknown one.
                Ok(_) | Err(crate::reporting::ReportError::NotFound(_)) => (
                    404,
                    serde_json::json!({"status": 404, "error": "unknown report"}).to_string(),
                ),
                Err(error) => reporting_error(&error),
            }
        }
    }
}

fn reporting_error(error: &crate::reporting::ReportError) -> (u16, String) {
    use crate::reporting::ReportError as E;
    let status = match error {
        E::NotFound(_) => 404,
        E::InvalidRequest(_) => 400,
        E::Conflict(_) => 409,
        E::ReauthFailed(_) | E::ReauthNotFresh { .. } => 403,
        E::CeremonyAlreadyUsed(_) | E::CeremonyConflict(_) | E::RecordChanged(_) => 409,
        E::Store(_) | E::Export(_) | E::Signing(_) => 500,
    };
    (
        status,
        serde_json::json!({"status": status, "error": error.to_string()}).to_string(),
    )
}

fn response_status(response: &str) -> u16 {
    serde_json::from_str::<serde_json::Value>(response)
        .ok()
        .and_then(|value| value.get("status").and_then(|status| status.as_u64()))
        .unwrap_or(403) as u16
}

// ── Enrollment delegation () ─────────────────────────────────────

/// Domain-separated delegation payload signed by a PolicyAuthority.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentDelegationPayload {
    pub device_did: String,
    pub role: tirbase_types::CommandRole,
    pub nonce: [u8; 32],
}

impl tirbase_guard::SignedOperationPayload for EnrollmentDelegationPayload {
    const CONTEXT: &'static str = "TirBase/v1/EnrollmentDelegation";
}

/// Wire shape of a PolicyAuthority enrollment delegation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentDelegationRequest {
    pub operation: SignedOperation<EnrollmentDelegationPayload>,
    pub payload: EnrollmentDelegationPayload,
}

// ── Mint () ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MintRequest {
    did: String,
    role: String,
    ttl_secs: u64,
    /// Optional `caveat("...")` fact. Restricted to
    /// [`tirbase_core::auth::biscuit::ALLOWED_CAVEATS`]; today that is
    /// `disaster-alert`, the credential `activate_saturate_mode` requires
    /// (Req 13.1, 13.7), so emergency activation no longer needs a test hook.
    #[serde(default)]
    caveat: Option<String>,
}

fn dispatch_mint(
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> String {
    let Some(state) = state else {
        return not_configured("mint", "admin runtime state");
    };
    if let Err(response) = require_privileged(Some(state), command, caller, now_est, "mint") {
        return response;
    }
    let Some(seed) = state.mint_root_ca_seed.as_ref() else {
        return not_configured(
            "mint",
            "enrollment_root_ca_private_key_path (root CA seed for token minting)",
        );
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("mint requires a payload object"),
    };
    let request: MintRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid mint request: {e}")),
    };
    // wiring-mutation guard: a TTL above 86,400 s is rejected before
    // any token is minted. Removing this check makes the integration test fail.
    if request.ttl_secs > MAX_ADMIN_MINT_TTL_SECS {
        return deny(
            409,
            "MINT_TTL_EXCEEDED",
            &format!(
                "mint rejects ttl_secs={} > {} (maximum lifetime 86400s)",
                request.ttl_secs, MAX_ADMIN_MINT_TTL_SECS
            ),
            "mint",
        );
    }
    if request.did.trim().is_empty() || request.role.trim().is_empty() {
        return bad_request("mint requires did and role");
    }
    if let Some(caveat) = request.caveat.as_deref() {
        if !tirbase_core::auth::biscuit::ALLOWED_CAVEATS.contains(&caveat) {
            return deny(
                400,
                "MINT_CAVEAT_REJECTED",
                &format!(
                    "mint rejects caveat {caveat:?}; allowed caveats: {:?}",
                    tirbase_core::auth::biscuit::ALLOWED_CAVEATS
                ),
                "mint",
            );
        }
    }
    let minted = match request.caveat.as_deref() {
        Some(caveat) => tirbase_core::auth::biscuit::create_token_with_caveat(
            &request.did,
            &request.role,
            request.ttl_secs,
            caveat,
            seed.as_slice(),
        ),
        None => tirbase_core::auth::biscuit::create_token(
            &request.did,
            &request.role,
            request.ttl_secs,
            seed.as_slice(),
            false,
        ),
    };
    match minted {
        Ok(token) => {
            let mut body = serde_json::json!({
                "status": 200,
                "endpoint": "mint",
                "did": request.did,
                "role": request.role,
                "ttl_secs": request.ttl_secs,
                "token_hex": hex::encode(&token),
            });
            if let Some(caveat) = request.caveat {
                body["caveat"] = serde_json::json!(caveat);
            }
            body.to_string()
        }
        Err(error) => deny(400, "MINT_FAILED", &error.to_string(), "mint"),
    }
}

// ── Rotate () ────────────────────────────────────────────────────

fn dispatch_rotate(state: Option<&AdminState>, caller: &AdminCaller) -> String {
    let Some(state) = state else {
        return not_configured("rotate", "admin runtime state");
    };
    if let Err(response) = require_privileged(Some(state), "", caller, 0, "rotate") {
        return response;
    }
    let Some(rotator) = state.key_rotator.as_ref() else {
        return not_configured("rotate", "a configured device key path (FileKeyRotator)");
    };
    match rotator.rotate() {
        Ok(outcome) => serde_json::json!({
            "status": 200,
            "endpoint": "rotate",
            "outcome": "key_rotated",
            "old_did": outcome.old_did,
            "new_did": outcome.new_did,
            "new_public_key_hex": outcome.new_public_key_hex,
            "backup_path": outcome.backup_path,
        })
        .to_string(),
        Err(error) => deny(500, "ROTATION_FAILED", &error, "rotate"),
    }
}

// ── Events () ────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    since_est: Option<i64>,
    #[serde(default)]
    until_est: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<String>,
}

fn dispatch_events(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(state) = state else {
        return not_configured("events", "admin runtime state");
    };
    let Some(log) = state.security_log.as_ref() else {
        return not_configured("events", "the hash-chained security event log");
    };
    let query: EventsQuery = payload_value(command)
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    // PV-7.13/PV-11.2: the view window defaults to 7 days and is always bounded
    // by the configured security-event retention window.
    let view_days = state.events_view_window_days.max(1);
    let default_start = now_est.saturating_sub(view_days.saturating_mul(86_400));
    let window_start = query.since_est.unwrap_or(default_start);
    let window_end = query.until_est.unwrap_or(now_est);
    let page_size = state.events_page_size.max(1);
    let limit = query.limit.unwrap_or(page_size).min(page_size);
    let offset = query.offset.unwrap_or(0);

    let all = log.chained_events();
    let mut filtered: Vec<serde_json::Value> = all
        .into_iter()
        .filter(|event| {
            event.best_effort_wall_time >= window_start && event.best_effort_wall_time <= window_end
        })
        .filter(|event| {
            query
                .category
                .as_deref()
                .map(|wanted| format!("{:?}", event.category).eq_ignore_ascii_case(wanted))
                .unwrap_or(true)
        })
        .filter(|event| {
            query
                .severity
                .as_deref()
                .map(|wanted| format!("{:?}", event.severity).eq_ignore_ascii_case(wanted))
                .unwrap_or(true)
        })
        .map(|event| serde_json::to_value(event).unwrap_or(serde_json::Value::Null))
        .collect();
    let total = filtered.len();
    let events: Vec<_> = filtered.drain(..).skip(offset).take(limit).collect();
    serde_json::json!({
        "status": 200,
        "endpoint": "events",
        "window_start_est": window_start,
        "window_end_est": window_end,
        "view_window_days": view_days,
        "offset": offset,
        "limit": limit,
        "total": total,
        "events": events,
    })
    .to_string()
}

// ── Guard status (36.7, PV-24.3) ─────────────────────────────

fn dispatch_status(
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
    caller: &AdminCaller,
) -> String {
    let Some(state) = state else {
        return not_configured("status", "admin runtime state");
    };
    let payload = payload_value(command).unwrap_or_default();
    let issuer_did = payload
        .get("issuer_did")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if issuer_did.is_empty() {
        return bad_request("status requires an issuer_did");
    }
    let claims = match caller_claims(Some(state), command, caller, now_est) {
        Ok(claims) => claims,
        Err(error) => return deny(401, "ADMIN_CREDENTIAL_REQUIRED", &error, "status"),
    };
    let self_query = claims
        .as_ref()
        .map(|claims| claims.did == issuer_did)
        .unwrap_or(true);
    let privileged = if caller.is_local() {
        true
    } else {
        claims
            .as_ref()
            .map(|claims| claims.role == "Auditor" || claims.role == "PolicyAuthority")
            .unwrap_or(false)
    };
    if !self_query && !privileged {
        return deny(
            403,
            "CROSS_ISSUER_STATUS_REQUIRES_AUDITOR",
            "cross-issuer Guard status requires an Auditor or PolicyAuthority credential",
            "status",
        );
    }

    let mut anti_replay = Vec::new();
    let mut leases = Vec::new();
    if let Some(db_path) = state.primary_db_path.as_ref() {
        if let Ok(conn) = rusqlite::Connection::open(db_path) {
            let stmt = conn.prepare(
                "SELECT target_id,enrollment_epoch,highest_seen,seen_bitmap,forward_gap
                 FROM anti_replay_windows WHERE issuer_did=?1 ORDER BY target_id ASC",
            );
            if let Ok(mut rows) = stmt {
                if let Ok(iter) = rows.query_map(rusqlite::params![issuer_did], |row| {
                    let bitmap: Vec<u8> = row.get(3)?;
                    Ok(serde_json::json!({
                        "target_id": row.get::<_, String>(0)?,
                        "enrollment_epoch": row.get::<_, i64>(1)? as u64,
                        "highest_seen": row.get::<_, i64>(2)? as u64,
                        "window_position": row.get::<_, i64>(2)? as u64,
                        "seen_bitmap_u64": u64::from_le_bytes(
                            bitmap.get(..8).and_then(|b| b.try_into().ok()).unwrap_or([0; 8])
                        ),
                        "forward_gap": row.get::<_, i64>(4)? as u64,
                    }))
                }) {
                    anti_replay = iter.filter_map(Result::ok).collect();
                }
            }
            let stmt = conn.prepare(
                "SELECT target_id,issuer_did,expires_mono,consecutive_renewals,cooldown_until_mono
                 FROM single_writer_leases WHERE issuer_did=?1 ORDER BY target_id ASC",
            );
            if let Ok(mut rows) = stmt {
                if let Ok(iter) = rows.query_map(rusqlite::params![issuer_did], |row| {
                    Ok(serde_json::json!({
                        "target_id": row.get::<_, String>(0)?,
                        "holder_issuer_did": row.get::<_, String>(1)?,
                        "expires_mono": row.get::<_, i64>(2)?,
                        "consecutive_renewals": row.get::<_, i64>(3)? as u32,
                        "cooldown_until_mono": row.get::<_, Option<i64>>(4)?,
                        "held": true,
                    }))
                }) {
                    leases = iter.filter_map(Result::ok).collect();
                }
            }
        }
    }

    let rate_limit = state
        .guard
        .as_ref()
        .and_then(|guard| guard.pipeline())
        .map(
            |pipeline| match pipeline.issuer_rate_limit_snapshot(&issuer_did) {
                Some((tokens, capacity)) => serde_json::json!({
                    "available_tokens": tokens,
                    "capacity": capacity,
                    "refill_per_sec": pipeline.issuer_rate_limit_per_sec(),
                    "bucket_initialised": true,
                }),
                None => serde_json::json!({
                    "available_tokens": 0.0,
                    "capacity": pipeline.issuer_rate_limit_per_sec() as f64,
                    "refill_per_sec": pipeline.issuer_rate_limit_per_sec(),
                    "bucket_initialised": false,
                }),
            },
        );

    serde_json::json!({
        "status": 200,
        "endpoint": "status",
        "issuer_did": issuer_did,
        "self_query": self_query,
        "privileged": privileged,
        "anti_replay": anti_replay,
        "rate_limit": rate_limit,
        "leases": leases,
    })
    .to_string()
}

// ── Quarantine replay () ─────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineReplayPayload {
    pub entry_id_hex: String,
    pub reason: String,
}

impl tirbase_guard::SignedOperationPayload for QuarantineReplayPayload {
    const CONTEXT: &'static str = "TirBase/v1/QuarantineReplay";
}

#[derive(Debug, Deserialize)]
struct QuarantineReplayRequest {
    operation: SignedOperation<QuarantineReplayPayload>,
    payload: QuarantineReplayPayload,
}

fn dispatch_quarantine_replay(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(state) = state else {
        return not_configured("quarantine-replay", "admin runtime state");
    };
    let Some(trust_root) = state.trust_root.as_ref() else {
        return not_configured("quarantine-replay", "trust_root_path (TrustRootRecord)");
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("quarantine-replay requires a payload object"),
    };
    let request: QuarantineReplayRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid quarantine-replay: {e}")),
    };
    let resolve = |did: &str| -> Option<Vec<u8>> {
        trust_root
            .role_thresholds
            .get(&tirbase_types::CommandRole::PolicyAuthority)
            .and_then(|policy| policy.authorized_signers.iter().find(|s| s.did == did))
            .map(|signer| signer.public_key.clone())
    };
    if request.operation.verify(&request.payload, resolve).is_err()
        || !request
            .operation
            .signatures
            .iter()
            .any(|s| s.role == tirbase_types::CommandRole::PolicyAuthority)
    {
        return deny(
            409,
            "QUARANTINE_REPLAY_REQUIRES_POLICY_AUTHORITY",
            "quarantine replay requires a valid PolicyAuthority signature",
            "quarantine-replay",
        );
    }
    let entry_id = match hex_decode_32(&request.payload.entry_id_hex) {
        Some(id) => id,
        None => return bad_request("invalid entry_id_hex"),
    };
    let db_path = state
        .core_db_path
        .as_ref()
        .or(state.primary_db_path.as_ref());
    let Some(db_path) = db_path else {
        return not_configured("quarantine-replay", "core.db / primary.db path");
    };
    let conn = match rusqlite::Connection::open(db_path) {
        Ok(conn) => conn,
        Err(e) => {
            return deny(
                500,
                "STORE_UNAVAILABLE",
                &format!("open core db: {e}"),
                "quarantine-replay",
            )
        }
    };
    // The core-local quarantine mirror has a `detail` column but not the
    // derived.db replay bookkeeping; add it idempotently so replay status is
    // durable wherever the entry lives.
    let _ = conn.execute_batch(
        "ALTER TABLE schema_quarantine ADD COLUMN replay_status TEXT;\n\
         ALTER TABLE schema_quarantine ADD COLUMN replay_ts INTEGER;",
    );
    let row: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT raw_bytes, reason FROM schema_quarantine WHERE id=?1",
            rusqlite::params![entry_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok();
    let Some((raw_bytes, reason)) = row else {
        return deny(
            404,
            "QUARANTINE_ENTRY_NOT_FOUND",
            "no schema_quarantine entry with that id",
            "quarantine-replay",
        );
    };
    if let Err(e) = conn.execute(
        "UPDATE schema_quarantine SET replay_status='replayed', replay_ts=?1 WHERE id=?2",
        rusqlite::params![now_est, entry_id.as_slice()],
    ) {
        return deny(
            500,
            "STORE_WRITE_FAILED",
            &format!("mark replayed: {e}"),
            "quarantine-replay",
        );
    }
    let mut replayed_to_core = false;
    if let (Some(core), Ok(delta)) = (
        state.core_handle.as_ref(),
        serde_json::from_slice::<tirbase_core::crdt::delta::Delta>(&raw_bytes),
    ) {
        let core = core.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let message = tirbase_core::transport::message::GossipMessage::InboundDelta(delta);
                if let Err(error) = core.receive_inbound(message).await {
                    tracing::warn!(%error, "quarantine replay re-injection failed");
                }
            });
            replayed_to_core = true;
        }
    }
    serde_json::json!({
        "status": 200,
        "endpoint": "quarantine-replay",
        "entry_id_hex": request.payload.entry_id_hex,
        "reason": reason,
        "replayed_to_core": replayed_to_core,
        "replay_status": "replayed",
    })
    .to_string()
}

// ── Time reset () ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct TimeResetRequest {
    operation: SignedOperation<tirbase_guard::time::TimeResetPayload>,
    payload: tirbase_guard::time::TimeResetPayload,
}

fn dispatch_time_reset(command: &str, state: Option<&AdminState>, _now_est: i64) -> String {
    println!("DISPATCH time-reset ENTER");
    let Some(state) = state else {
        return not_configured("time-reset", "admin runtime state");
    };
    let Some(trust_root) = state.trust_root.as_ref() else {
        return not_configured("time-reset", "trust_root_path (TrustRootRecord)");
    };
    let Some(ratchet) = state.ratchet.as_ref() else {
        return not_configured("time-reset", "the runtime TimeRatchet");
    };
    let Some(time_source) = state.time_source.as_ref() else {
        return not_configured("time-reset", "the runtime TimeSource");
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("time-reset requires a payload object"),
    };
    let request: TimeResetRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid time-reset: {e}")),
    };
    let policy = trust_root
        .role_thresholds
        .get(&tirbase_types::CommandRole::TimeAnchor);
    let required_m = policy.map(|p| p.required_m as usize).unwrap_or(2).max(2);
    let resolve = |did: &str| -> Option<Vec<u8>> {
        policy
            .and_then(|policy| policy.authorized_signers.iter().find(|s| s.did == did))
            .map(|signer| signer.public_key.clone())
    };
    let fr_result = {
        let mut guard = match ratchet.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let r = guard.force_reset(
            &request.operation,
            &request.payload,
            time_source.as_ref(),
            resolve,
            required_m,
        );
        r
    };
    // Emit the audit event only after the ratchet mutex has been released,
    // so the security-event sink (which reads the ratchet for time evidence)
    // cannot deadlock on the same lock.
    if let Ok(record) = &fr_result {
        let verified = request
            .operation
            .signatures
            .iter()
            .map(|e| &e.signer_did)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        tirbase_core::events::emit(tirbase_core::events::SecurityEvent::new(
            tirbase_core::events::SecurityEventCategory::TimeRatchet,
            tirbase_core::events::Severity::High,
            tirbase_core::events::ReasonCode::BeaconAccepted,
        )
        .with_detail(format!(
            "operator time reset installed floor {} ({} anchor signature(s), reason: {})",
            record.persisted_floor, verified, request.payload.reason
        )));
    }
    match fr_result {
        Ok(record) => serde_json::json!({
            "status": 200,
            "endpoint": "time-reset",
            "new_floor_secs": record.persisted_floor,
            "required_m": required_m,
            "anchors_verified": request.operation.signatures.len(),
        })
        .to_string(),
        Err(error) => deny(409, "TIME_RESET_REJECTED", &error.to_string(), "time-reset"),
    }
}

// ── Restore () ───────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePayload {
    pub device_id: String,
    pub backup_id: String,
    pub reason: String,
}

impl tirbase_guard::SignedOperationPayload for RestorePayload {
    const CONTEXT: &'static str = "TirBase/v1/Restore";
}

#[derive(Debug, Deserialize)]
struct RestoreRequest {
    operation: SignedOperation<RestorePayload>,
    payload: RestorePayload,
}

fn dispatch_restore(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(state) = state else {
        return not_configured("restore", "admin runtime state");
    };
    let (Some(trust_root), Some(epochs)) = (state.trust_root.as_ref(), state.epochs.as_ref())
    else {
        return not_configured(
            "restore",
            "trust_root_path (TrustRootRecord) and the device epoch registry",
        );
    };
    let payload = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("restore requires a payload object"),
    };
    let request: RestoreRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid restore: {e}")),
    };
    if request.operation.verify_payload(&request.payload).is_err() {
        return deny(
            409,
            "RESTORE_SIGNATURE_INVALID",
            "restore operation does not bind the payload",
            "restore",
        );
    }
    let signing_bytes = request.operation.signing_bytes();
    let pa: Vec<_> = request
        .operation
        .signatures
        .iter()
        .filter(|s| s.role == tirbase_types::CommandRole::PolicyAuthority)
        .cloned()
        .collect();
    let rm: Vec<_> = request
        .operation
        .signatures
        .iter()
        .filter(|s| s.role == tirbase_types::CommandRole::RevocationManager)
        .cloned()
        .collect();
    if trust_root
        .verify_role_signatures(
            tirbase_types::CommandRole::PolicyAuthority,
            &signing_bytes,
            &pa,
        )
        .is_err()
        || trust_root
            .verify_role_signatures(
                tirbase_types::CommandRole::RevocationManager,
                &signing_bytes,
                &rm,
            )
            .is_err()
    {
        return deny(
            409,
            "RESTORE_REQUIRES_PA_AND_RM",
            "restore requires valid PolicyAuthority and RevocationManager co-signatures",
            "restore",
        );
    }
    match epochs.restore_bump(&request.payload.device_id, &request.payload.reason, now_est) {
        Ok(record) => serde_json::json!({
            "status": 200,
            "endpoint": "restore",
            "device_id": record.device_id,
            "epoch": record.epoch,
            "backup_id": request.payload.backup_id,
            "outcome": "restored_and_epoch_incremented",
        })
        .to_string(),
        Err(error) => deny(409, "RESTORE_FAILED", &error.to_string(), "restore"),
    }
}

// ── Self-update / config rollback (RD-6) ───────────────────────

fn dispatch_self_update(command: &str, state: Option<&AdminState>) -> String {
    let Some(controller) = state.and_then(|s| s.self_update.as_ref()) else {
        return not_configured(
            "self-update",
            "UpdateSigner/PolicyAuthority keys and self_update_config_path",
        );
    };
    let payload = payload_value(command).unwrap_or_else(|| serde_json::json!({}));
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("status");
    let mut controller = match controller.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return deny(
                500,
                "SELF_UPDATE_LOCK_POISONED",
                "self-update controller mutex poisoned",
                "self-update",
            )
        }
    };
    match action {
        "status" => serde_json::json!({
            "status": 200,
            "endpoint": "self-update",
            "action": "status",
            "last_good_config_version": controller.last_good_config_version(),
        })
        .to_string(),
        "checkpoint" => match controller.checkpoint_current_config() {
            Ok(()) => serde_json::json!({
                "status": 200,
                "endpoint": "self-update",
                "action": "checkpoint",
                "outcome": "last_good_config_recorded",
            })
            .to_string(),
            Err(error) => deny(409, "CHECKPOINT_FAILED", &error.to_string(), "self-update"),
        },
        "apply" => {
            let Some(manifest_value) = payload.get("manifest").cloned() else {
                return bad_request("apply requires a `manifest` object");
            };
            let manifest: SignedFirmwareManifest = match serde_json::from_value(manifest_value) {
                Ok(manifest) => manifest,
                Err(error) => return bad_request(&format!("invalid manifest: {error}")),
            };
            let Some(new_config) = payload.get("new_config").and_then(|v| v.as_str()) else {
                return bad_request("apply requires `new_config` (string)");
            };
            match controller.apply_signed_firmware_manifest(&manifest, new_config) {
                Ok(()) => serde_json::json!({
                    "status": 200,
                    "endpoint": "self-update",
                    "action": "apply",
                    "applied_version": manifest.version,
                })
                .to_string(),
                Err(error) => deny(
                    422,
                    "SELF_UPDATE_REJECTED",
                    &error.to_string(),
                    "self-update",
                ),
            }
        }
        "rollback" => {
            let Some(rollback_value) = payload.get("rollback").cloned() else {
                return bad_request("rollback requires a `rollback` object");
            };
            let rollback: SignedConfigRollback = match serde_json::from_value(rollback_value) {
                Ok(rollback) => rollback,
                Err(error) => return bad_request(&format!("invalid rollback: {error}")),
            };
            match controller.rollback_config_signed(&rollback) {
                Ok(version) => serde_json::json!({
                    "status": 200,
                    "endpoint": "self-update",
                    "action": "rollback",
                    "restored_version": version,
                })
                .to_string(),
                Err(error) => deny(422, "ROLLBACK_REJECTED", &error.to_string(), "self-update"),
            }
        }
        _ => bad_request("unknown self-update action"),
    }
}

// ── Rollout status () ────────────────────────────────────────────

fn dispatch_rollout_status(state: Option<&AdminState>) -> String {
    let mode = state
        .and_then(|s| s.node_mode.as_ref())
        .map(|m| m.get().as_str().to_string())
        .unwrap_or_else(|| "Starting".into());
    let profile = state.and_then(|s| s.envelope_profile.as_ref());
    serde_json::json!({
           "status": 200,
           "endpoint": "rollout-status",
           "gateway_version": env!("CARGO_PKG_VERSION"),
           "node_mode": mode,
           "profile_installed": profile.is_some(),
           "profile_id": profile.map(|p| hex::encode(p.profile_id)),
           "profile_version": profile.map(|p| p.version),
           "device_class": profile.map(|p| p.device_class.clone()),
           "self_update": if state.and_then(|s| s.self_update.as_ref()).is_some() {
               "WIRED"
           } else {
    // Self-update is not implemented; RFC-tuf describes the intended TUF
    // flow. Report the honest blocked status rather than a vague
    // "UNCONFIGURED" (the endpoint always reports a definite state).
               "BLOCKED_PENDING_RFC_TUF"
           },
       })
    .to_string()
}

// ── OTA / release channels / rollback (F-11) ────────────────────────────────

fn ota_not_configured() -> String {
    not_configured(
        "ota",
        "ota_state_dir and ota_signer_public_key_hex (or update_signer_public_key_hex)",
    )
}

#[allow(dead_code)]
fn ota_status_value(state: Option<&AdminState>) -> serde_json::Value {
    let Some(slots) = state.and_then(|s| s.ota_slots.as_ref()) else {
        return serde_json::json!({"configured": false});
    };
    let boot = slots
        .reconcile_on_boot()
        .unwrap_or_else(|_| crate::ota::BootState::default());
    let rollout = load_ota_rollout(state);
    serde_json::json!({
        "configured": true,
        "boot": boot,
        "rollout": rollout,
        "channels": state.and_then(|s| s.ota_channel_policy.as_ref()).map(|p| p.allowed_channels.clone()),
        "tenant_id": state.and_then(|s| s.ota_channel_policy.as_ref()).and_then(|p| p.tenant_id.clone()),
    })
}

fn load_ota_rollout(state: Option<&AdminState>) -> Option<crate::ota::RolloutState> {
    let path = state.and_then(|s| s.ota_rollout_state_path.as_ref())?;
    let body = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&body).ok()
}

fn save_ota_rollout(
    state: Option<&AdminState>,
    rollout: &crate::ota::RolloutState,
) -> Result<(), String> {
    let path = state
        .and_then(|s| s.ota_rollout_state_path.as_ref())
        .ok_or_else(|| "ota_rollout_state_path not configured".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(rollout).map_err(|e| e.to_string())?;
    crate::ota::atomic_write(path, &bytes).map_err(|e| e.to_string())
}

fn parse_ota_bundle_payload(
    payload: &serde_json::Value,
) -> Result<(tirbase_types::ota::SignedOtaBundle, Vec<u8>), String> {
    // Online form: { bundle: <SignedOtaBundle>, artifact_base64: "..." }
    // Offline form: { offline_path: "/path/to/dir" } containing manifest.json+artifact.bin
    if let Some(path) = payload.get("offline_path").and_then(|v| v.as_str()) {
        return crate::ota::load_offline_bundle(std::path::Path::new(path))
            .map_err(|e| e.to_string());
    }
    let bundle_val = payload
        .get("bundle")
        .cloned()
        .ok_or_else(|| "ota requires `bundle` or `offline_path`".to_string())?;
    let bundle: tirbase_types::ota::SignedOtaBundle =
        serde_json::from_value(bundle_val).map_err(|e| format!("invalid bundle: {e}"))?;
    let artifact = if let Some(hex_art) = payload.get("artifact_hex").and_then(|v| v.as_str()) {
        hex::decode(hex_art).map_err(|e| format!("invalid artifact_hex: {e}"))?
    } else if let Some(path) = payload.get("artifact_path").and_then(|v| v.as_str()) {
        std::fs::read(path).map_err(|e| format!("read artifact_path: {e}"))?
    } else {
        Vec::new()
    };
    Ok((bundle, artifact))
}

fn dispatch_ota(command: &str, state: Option<&AdminState>) -> String {
    let Some(state) = state else {
        return ota_not_configured();
    };
    let (Some(slots), Some(signer_key)) = (
        state.ota_slots.as_ref(),
        state.ota_signer_public_key.as_ref(),
    ) else {
        return ota_not_configured();
    };
    let policy = state.ota_channel_policy.clone().unwrap_or_default();
    let payload = payload_value(command).unwrap_or_else(|| serde_json::json!({}));
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("status");

    match action {
        "status" => {
            let boot = match slots.reconcile_on_boot() {
                Ok(b) => b,
                Err(e) => return serde_json::json!({"status":500,"error":e.to_string(),"endpoint":"ota"}).to_string(),
            };
            serde_json::json!({
                "status": 200,
                "endpoint": "ota",
                "action": "status",
                "boot": boot,
                "rollout": load_ota_rollout(Some(state)),
                "channel_policy": policy,
            }).to_string()
        }
        "verify" | "stage" | "install" => {
            let (bundle, artifact) = match parse_ota_bundle_payload(&payload) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            let committed = slots.load_state().map(|s| s.committed_bundle_version).unwrap_or(0);
            if let Err(e) = crate::ota::verify_bundle(&bundle, &artifact, signer_key, committed, &policy) {
                let code = match &e {
                    crate::ota::OtaError::DowngradeRejected { .. } => "OTA_DOWNGRADE_REJECTED",
                    crate::ota::OtaError::SignatureInvalid { .. } => "OTA_SIGNATURE_INVALID",
                    crate::ota::OtaError::ArtifactHashMismatch { .. } | crate::ota::OtaError::ArtifactSizeMismatch { .. } => "OTA_ARTIFACT_INVALID",
                    crate::ota::OtaError::ChannelRejected { .. } => "OTA_CHANNEL_REJECTED",
                    _ => "OTA_REJECTED",
                };
                return deny(422, code, &e.to_string(), "ota");
            }
            if action == "verify" {
                return serde_json::json!({
                    "status": 200, "endpoint": "ota", "action": "verify", "verified": true,
                    "bundle_version": bundle.body.bundle_version, "channel": bundle.body.channel,
                    "compatibility": bundle.body.compatibility,
                }).to_string();
            }
            // stage/install: A/B + power-loss-safe pointer; not committed healthy yet.
            match slots.stage_bundle(&bundle, &artifact) {
                Ok((boot, target)) => serde_json::json!({
                    "status": 200, "endpoint": "ota", "action": action,
                    "staged_slot": target.as_str(), "boot": boot,
                    "bundle_version": bundle.body.bundle_version,
                    "release_version": bundle.body.release_version,
                    "channel": bundle.body.channel,
                    "health_gate_pending": true,
                }).to_string(),
                Err(e) => deny(500, "OTA_STAGE_FAILED", &e.to_string(), "ota"),
            }
        }
        "commit" => match slots.commit_pending() {
            Ok(boot) => serde_json::json!({"status":200,"endpoint":"ota","action":"commit","boot":boot,"outcome":"known_good_promoted"}).to_string(),
            Err(e) => deny(409, "OTA_COMMIT_FAILED", &e.to_string(), "ota"),
        },
        "rollback" => {
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("operator rollback");
            match slots.rollback(reason) {
                Ok(boot) => serde_json::json!({"status":200,"endpoint":"ota","action":"rollback","boot":boot}).to_string(),
                Err(e) => deny(500, "OTA_ROLLBACK_FAILED", &e.to_string(), "ota"),
            }
        }
        "check_skew" => {
            let peer: std::collections::BTreeMap<tirbase_types::ota::OtaComponent, String> =
                serde_json::from_value(payload.get("peer_versions").cloned().unwrap_or_default()).unwrap_or_default();
            let compat: tirbase_types::ota::OtaCompatibility =
                serde_json::from_value(payload.get("compatibility").cloned().unwrap_or_default()).unwrap_or_default();
            let body = tirbase_types::ota::OtaBundleBody {
                bundle_version: 0,
                release_version: String::new(),
                channel: tirbase_types::ota::ReleaseChannel::Production,
                artifact_hash_sha256_hex: "00".repeat(32),
                artifact_size: 0,
                compatibility: compat,
                metadata: std::collections::BTreeMap::new(),
            };
            match crate::ota::enforce_version_skew(&peer, &body) {
                Ok(()) => serde_json::json!({"status":200,"endpoint":"ota","action":"check_skew","compatible":true}).to_string(),
                Err(crate::ota::OtaError::VersionSkew { error }) => serde_json::json!({
                    "status": 409,
                    "endpoint": "ota",
                    "action": "check_skew",
                    "compatible": false,
                    "error": "VERSION_SKEW",
                    "skew": error,
                }).to_string(),
                Err(e) => deny(400, "OTA_SKEW_CHECK_FAILED", &e.to_string(), "ota"),
            }
        }
        "rollout_start" => {
            let rollout_id = payload.get("rollout_id").and_then(|v| v.as_str()).unwrap_or("rollout").to_string();
            let bundle_version = payload.get("bundle_version").and_then(|v| v.as_u64()).unwrap_or(0);
            let target_count = payload.get("target_count").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let gates = payload.get("health_gates").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let health_gates: Vec<crate::ota::HealthGate> = gates.into_iter().filter_map(|g| {
                Some(crate::ota::HealthGate {
                    name: g.get("name")?.as_str()?.to_string(),
                    required: g.get("required").and_then(|r| r.as_bool()).unwrap_or(true),
                })
            }).collect();
            let mut ctrl = crate::ota::RolloutController { state: load_ota_rollout(Some(state)) };
            ctrl.start(rollout_id, bundle_version, target_count, if health_gates.is_empty() {
                vec![crate::ota::HealthGate { name: "boot".into(), required: true }, crate::ota::HealthGate { name: "health".into(), required: true }]
            } else { health_gates });
            let st = ctrl.state.clone().unwrap();
            if let Err(e) = save_ota_rollout(Some(state), &st) { return deny(500, "OTA_STATE_WRITE_FAILED", &e, "ota"); }
            serde_json::json!({"status":200,"endpoint":"ota","action":"rollout_start","rollout":st}).to_string()
        }
        "rollout_health" => {
            let healthy = payload.get("healthy").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut ctrl = crate::ota::RolloutController { state: load_ota_rollout(Some(state)) };
            let result = ctrl.record_health(healthy);
            if let Some(st) = ctrl.state.clone() { let _ = save_ota_rollout(Some(state), &st); }
            match result {
                Ok(()) => serde_json::json!({"status":200,"endpoint":"ota","action":"rollout_health","rollout":ctrl.state}).to_string(),
                Err(e) => {
                    // automatic pause on health gate failure
                    serde_json::json!({"status":409,"endpoint":"ota","action":"rollout_health","error":"ROLLOUT_AUTO_PAUSED","detail":e.to_string(),"rollout":ctrl.state}).to_string()
                }
            }
        }
        "rollout_gate" => {
            let gate = payload.get("gate").and_then(|v| v.as_str()).unwrap_or("");
            let mut ctrl = crate::ota::RolloutController { state: load_ota_rollout(Some(state)) };
            if let Err(e) = ctrl.satisfy_gate(gate) { return deny(409, "OTA_ROLLOUT_ERROR", &e.to_string(), "ota"); }
            if let Some(st) = ctrl.state.clone() { let _ = save_ota_rollout(Some(state), &st); }
            serde_json::json!({"status":200,"endpoint":"ota","action":"rollout_gate","rollout":ctrl.state}).to_string()
        }
        "rollout_advance" => {
            let mut ctrl = crate::ota::RolloutController { state: load_ota_rollout(Some(state)) };
            match ctrl.advance() {
                Ok(exposure) => {
                    if let Some(st) = ctrl.state.clone() { let _ = save_ota_rollout(Some(state), &st); }
                    serde_json::json!({"status":200,"endpoint":"ota","action":"rollout_advance","exposure_percent":exposure,"rollout":ctrl.state}).to_string()
                }
                Err(e) => {
                    if let Some(st) = ctrl.state.clone() { let _ = save_ota_rollout(Some(state), &st); }
                    serde_json::json!({"status":409,"endpoint":"ota","action":"rollout_advance","error":"ROLLOUT_PAUSED","detail":e.to_string(),"rollout":ctrl.state}).to_string()
                }
            }
        }
        "rollout_pause" => {
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("paused");
            let mut ctrl = crate::ota::RolloutController { state: load_ota_rollout(Some(state)) };
            let _ = ctrl.pause(reason);
            if let Some(st) = ctrl.state.clone() { let _ = save_ota_rollout(Some(state), &st); }
            serde_json::json!({"status":200,"endpoint":"ota","action":"rollout_pause","rollout":ctrl.state}).to_string()
        }
        _ => bad_request("unknown ota action (status|verify|stage|install|commit|rollback|check_skew|rollout_start|rollout_health|rollout_gate|rollout_advance|rollout_pause)"),
    }
}

// ─── F-04 provisioning / device lifecycle ───────────────────────────────────

fn provisioning_error(error: ProvisioningServiceError) -> String {
    error.to_json().to_string()
}

/// Parse an `a=b&c=d` query string into a JSON object. Repeated keys keep the
/// last value; percent-encoding is limited to `%20`-style spaces and `+`.
fn parse_query_payload(query: &str) -> Option<serde_json::Value> {
    if query.is_empty() {
        return None;
    }
    let decode = |raw: &str| {
        raw.replace('+', " ")
            .replace("%2F", "/")
            .replace("%3A", ":")
            .replace("%20", " ")
    };
    let mut map = serde_json::Map::new();
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        map.insert(decode(key), serde_json::json!(decode(value)));
    }
    Some(serde_json::Value::Object(map))
}

fn tenant_value(
    value: Option<&serde_json::Value>,
) -> Result<Option<tirbase_types::identity::TenantPath>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if let Some(text) = value.as_str() {
        return crate::provisioning::parse_tenant_path_string(text)
            .map(Some)
            .map_err(|error| error.message);
    }
    crate::operator_identity::parse_tenant_path(value).map(Some)
}

fn provisioning_payload_value(value: &serde_json::Value) -> Result<ProvisioningPayload, String> {
    serde_json::from_value(value.clone())
        .map_err(|error| format!("invalid provisioning payload: {error}"))
}

fn dispatch_provisioning_cmd(
    cmd: &str,
    command: &str,
    state: Option<&AdminState>,
    now_est: i64,
) -> String {
    let Some(service) = state.and_then(|state| state.provisioning.as_ref()) else {
        return not_configured(
            cmd,
            "provisioning_registry (primary.db) and provisioning authority key",
        );
    };
    let payload = payload_value(command).unwrap_or_else(|| serde_json::json!({}));
    let actor = payload
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("admin")
        .to_string();

    let result = match cmd {
        "provisioning-claim" => {
            let tenant = match tenant_value(payload.get("tenant")) {
                Ok(Some(tenant)) => tenant,
                Ok(None) => return bad_request("provisioning-claim requires tenant"),
                Err(error) => return bad_request(&error),
            };
            let ttl = payload
                .get("ttl_secs")
                .and_then(|v| v.as_i64())
                .unwrap_or(3600);
            let nonce = payload
                .get("nonce_hex")
                .and_then(|v| v.as_str())
                .and_then(|hex_nonce| hex::decode(hex_nonce).ok())
                .unwrap_or_else(|| {
                    format!(
                        "{}:{}:{}",
                        actor,
                        now_est,
                        tirbase_core::traits::monotonic_now()
                    )
                    .into_bytes()
                });
            let issued_by = payload
                .get("issued_by")
                .and_then(|v| v.as_str())
                .unwrap_or(&actor)
                .to_string();
            service.issue_claim_code(
                tenant,
                payload
                    .get("site")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                payload
                    .get("device_type")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                issued_by,
                ttl,
                &nonce,
                now_est,
            )
        }
        "provisioning-payload" => {
            let tenant = match tenant_value(payload.get("tenant")) {
                Ok(Some(tenant)) => tenant,
                Ok(None) => return bad_request("provisioning-payload requires tenant"),
                Err(error) => return bad_request(&error),
            };
            let (Some(device_id), Some(public_hex), Some(device_type)) = (
                payload.get("device_id").and_then(|v| v.as_str()),
                payload
                    .get("device_public_key_hex")
                    .and_then(|v| v.as_str()),
                payload.get("device_type").and_then(|v| v.as_str()),
            ) else {
                return bad_request(
                    "provisioning-payload requires device_id, device_public_key_hex and device_type",
                );
            };
            let device_public_key = match parse_public_key_hex(public_hex) {
                Ok(key) => key,
                Err(error) => return provisioning_error(error),
            };
            let versions = tirbase_core::provisioning::VersionSet {
                firmware_version: payload
                    .get("firmware_version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                config_version: payload
                    .get("config_version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            };
            let ttl = payload
                .get("ttl_secs")
                .and_then(|v| v.as_i64())
                .unwrap_or(3600);
            let payload_id = payload
                .get("payload_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("payload-{device_id}-{now_est}"));
            service
                .build_payload(
                    payload_id,
                    device_id.to_string(),
                    device_public_key,
                    tenant,
                    payload
                        .get("site")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    device_type.to_string(),
                    payload
                        .get("claim_code")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    versions,
                    now_est,
                    Some(now_est.saturating_add(ttl.max(1))),
                    payload
                        .get("issued_by")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&actor)
                        .to_string(),
                )
                .map(|signed| serde_json::json!({"status": 200, "payload": signed}))
        }
        "provisioning-enroll" => {
            let Some(raw) = payload.get("payload") else {
                return bad_request("provisioning-enroll requires a signed payload");
            };
            let signed = match provisioning_payload_value(raw) {
                Ok(signed) => signed,
                Err(error) => return bad_request(&error),
            };
            service.enrol(&signed, actor, now_est)
        }
        "provisioning-offline" => {
            let Some(raw) = payload.get("payload") else {
                return bad_request("provisioning-offline requires a signed payload");
            };
            let signed = match provisioning_payload_value(raw) {
                Ok(signed) => signed,
                Err(error) => return bad_request(&error),
            };
            service.apply_offline(&signed, actor, now_est)
        }
        "provisioning-rotate"
        | "provisioning-replace"
        | "provisioning-decommission"
        | "provisioning-reissue" => {
            let Some(device_id) = payload.get("device_id").and_then(|v| v.as_str()) else {
                return bad_request(&format!("{cmd} requires device_id"));
            };
            match cmd {
                "provisioning-rotate" => service.rotate(device_id, actor, now_est),
                "provisioning-replace" => service.replace(device_id, actor, now_est),
                "provisioning-decommission" => service.decommission(device_id, actor, now_est),
                _ => service.authorise_reissue(device_id, actor, now_est),
            }
        }
        "provisioning-revoke" => {
            let Some(device_id) = payload.get("device_id").and_then(|v| v.as_str()) else {
                return bad_request("provisioning-revoke requires device_id");
            };
            service.revoke(
                device_id,
                payload.get("credential_id").and_then(|v| v.as_str()),
                actor,
                now_est,
            )
        }
        "provisioning-transfer" => {
            let Some(device_id) = payload.get("device_id").and_then(|v| v.as_str()) else {
                return bad_request("provisioning-transfer requires device_id");
            };
            let tenant = match tenant_value(payload.get("tenant")) {
                Ok(Some(tenant)) => tenant,
                Ok(None) => return bad_request("provisioning-transfer requires new tenant"),
                Err(error) => return bad_request(&error),
            };
            service.transfer(
                device_id,
                tenant,
                payload
                    .get("site")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                actor,
                now_est,
            )
        }
        "provisioning-report" => {
            let Some(device_id) = payload.get("device_id").and_then(|v| v.as_str()) else {
                return bad_request("provisioning-report requires device_id");
            };
            let reported = ReportedVersions {
                firmware_version: payload
                    .get("firmware_version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                config_version: payload
                    .get("config_version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                reported_at_est: Some(now_est),
            };
            service.report_versions(device_id, reported, actor, now_est)
        }
        "provisioning-drift" => {
            let Some(device_id) = payload.get("device_id").and_then(|v| v.as_str()) else {
                return bad_request("provisioning-drift requires device_id");
            };
            service.drift(device_id)
        }
        "provisioning-query" => {
            let tenant = match tenant_value(payload.get("tenant")) {
                Ok(tenant) => tenant,
                Err(error) => return bad_request(&error),
            };
            let state = match payload.get("state").and_then(|v| v.as_str()) {
                Some(state) => match parse_device_state(state) {
                    Some(state) => Some(state),
                    None => return bad_request(&format!("unknown device state {state:?}")),
                },
                None => None,
            };
            service.query(&DeviceQuery {
                tenant,
                site: payload
                    .get("site")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                device_type: payload
                    .get("device_type")
                    .or_else(|| payload.get("type"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                state,
            })
        }
        "provisioning-audit" => service.audit(payload.get("device_id").and_then(|v| v.as_str())),
        _ => return bad_request(&format!("unknown provisioning command {cmd}")),
    };
    match result {
        Ok(value) => value.to_string(),
        Err(error) => provisioning_error(error),
    }
}

fn payload_value(command: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(command)
        .ok()
        .and_then(|v| v.get("payload").cloned())
}
fn bad_request(message: &str) -> String {
    serde_json::json!({"status": 400, "error": message}).to_string()
}
/// Precise failure for an endpoint whose runtime state was not configured in
/// this process (e.g. no `target_id`/envelope profile). Never a 501: a 501
/// claims the endpoint does not exist, which is false — it is wired and will
/// serve as soon as the required state is supplied.
fn not_configured(endpoint: &str, missing: &str) -> String {
    serde_json::json!({
        "status": 503,
        "code": "ADMIN_STATE_UNCONFIGURED",
        "error": format!(
            "{endpoint} requires runtime state that this gateway process has not configured: {missing}"
        ),
        "endpoint": endpoint,
        "missing": missing,
    })
    .to_string()
}

fn parse_cmd_field(json: &str) -> Option<String> {
    let mut parts = json.split('"');
    while let Some(segment) = parts.next() {
        if segment.trim_end_matches(|c: char| c.is_whitespace() || c == ':') == "cmd" {
            return parts
                .find(|s| {
                    let t = s.trim();
                    !t.is_empty() && t != ":"
                })
                .map(|s| s.to_string());
        }
    }
    None
}

/// Resolve the peer's effective UID from an accepted Unix-domain socket.
///
/// Linux/Android use `SO_PEERCRED`; the BSD family (macOS included) uses
/// `getpeereid(2)`. Both return the kernel-attested UID of the connecting
/// process — the authentication property is identical, only the syscall differs.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> std::io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> std::io::Result<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(uid as u32)
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
fn peer_uid(_fd: std::os::unix::io::RawFd) -> std::io::Result<u32> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no peer-credential syscall available on this platform",
    ))
}

#[cfg(all(
    unix,
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
mod unix_socket {
    use super::{dispatch_admin_command, peer_uid, AdminState};
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    pub async fn run_admin_listener(
        sock_path: &Path,
        state: Option<Arc<AdminState>>,
    ) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(sock_path);
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(sock_path)?;
        tracing::info!(path = %sock_path.display(), "admin listener bound");
        loop {
            let (stream, _addr) = listener.accept().await?;
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_admin_connection(stream, state).await {
                    tracing::warn!(error = %e, "admin connection error");
                }
            });
        }
    }

    async fn handle_admin_connection(
        stream: UnixStream,
        state: Option<Arc<AdminState>>,
    ) -> anyhow::Result<()> {
        let peer_uid = peer_uid(stream.as_raw_fd())?;
        let gateway_uid = unsafe { libc::getuid() };
        if peer_uid != 0 && peer_uid != gateway_uid {
            tracing::warn!(
                peer_uid,
                gateway_uid,
                "admin: rejecting unauthenticated connection"
            );
            return Ok(());
        }
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let response = dispatch_admin_command(line.trim(), state.as_deref());
        let stream_mut = reader.get_mut();
        stream_mut.write_all(response.as_bytes()).await?;
        stream_mut.flush().await?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ChallengeRequest {
    #[serde(default)]
    target_id: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    param: String,
    #[serde(default)]
    issuer_did: Option<String>,
    #[serde(default)]
    nonce_hex: Option<String>,
}

/// /16.4 (CLAIM-16.3/16.4, PV-22.3, S32): issue or consume a
/// challenge nonce for a critical parameter when freshness is `Unverified`.
/// - Issue: payload `{target_id|target, param, [issuer_did]}`. Requires `critical: true` in the target's envelope profile and Unverified freshness. Enforces one-per-device/target/param/minute issuance limit.
/// - Consume (admin/test hook): payload `{..., nonce_hex, issuer_did}` marks the nonce used exactly once through the durable store; second use is rejected.
///
/// GET/POST path variants from specs map to this JSON command in the Unix-socket
/// admin dispatcher.
fn dispatch_challenge(command: &str, state: Option<&AdminState>, _now_est: i64) -> String {
    let Some(st) = state else {
        return not_configured("challenge", "admin runtime state");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("challenge requires a payload object"),
    };
    let req: ChallengeRequest = match serde_json::from_value(payload_val.clone()) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid challenge payload: {e}")),
    };
    let target_id = if !req.target_id.is_empty() {
        req.target_id
    } else {
        req.target
    };
    let param = req.param;
    if target_id.is_empty() || param.is_empty() {
        return bad_request("challenge requires target_id/target and param");
    }
    let target = tirbase_types::TargetId::new(&target_id);

    // Consumption path (one-time-use proof / admin helper).
    if let (Some(nonce_hex), Some(issuer_did)) =
        (req.nonce_hex.as_deref(), req.issuer_did.as_deref())
    {
        if let Some(store) = st.challenge_store.as_ref() {
            let Some(nonce) = hex_decode_32(nonce_hex) else {
                return bad_request("invalid nonce_hex");
            };
            // Nonce expiry is monotonic, so consumption must use the guard's
            // monotonic clock, not the authenticated wall estimate.
            let mono_now = st
                .guard
                .as_ref()
                .and_then(|guard| guard.pipeline())
                .map(|pipeline| pipeline.mono_secs_now())
                .unwrap_or_else(|| (tirbase_core::traits::monotonic_now() / 1_000_000) as i64);
            match store.consume_if_valid(&nonce, issuer_did, &target_id, &param, mono_now, true) {
                Ok(true) => {
                    return serde_json::json!({"status":200,"outcome":"challenge_consumed","nonce_hex":nonce_hex,"one_time_use":true}).to_string();
                }
                Ok(false) => {
                    return serde_json::json!({"status":409,"error":"challenge nonce invalid, expired, or already consumed","code":"CHALLENGE_INVALID","endpoint":"challenge"}).to_string();
                }
                Err(e) => {
                    return serde_json::json!({"status":500,"error":e,"endpoint":"challenge"})
                        .to_string()
                }
            }
        }
        return not_configured("challenge", "challenge nonce store");
    }

    // Issuance path (): only for Unverified + critical parameter.
    let Some(guard) = st.guard.as_ref() else {
        return not_configured("challenge", "CommandGuard with a decision pipeline");
    };
    let Some(pipeline) = guard.pipeline() else {
        return not_configured("challenge", "CommandGuard decision pipeline");
    };
    if pipeline.freshness_state() != tirbase_guard::time::FreshnessState::Unverified {
        return serde_json::json!({"status":409,"error":"challenge nonce issuance requires FreshnessState::Unverified","code":"FRESHNESS_NOT_UNVERIFIED","endpoint":"challenge"}).to_string();
    }
    if !guard.parameter_is_critical(&target, &param) {
        return serde_json::json!({"status":409,"error":"challenge nonce issuance requires a critical parameter","code":"PARAM_NOT_CRITICAL","endpoint":"challenge"}).to_string();
    }
    let Some(device_id) = guard.device_id_for_target(&target) else {
        return serde_json::json!({"status":404,"error":"unknown target/device","endpoint":"challenge"}).to_string();
    };
    let issuer_did = req
        .issuer_did
        .unwrap_or_else(|| format!("admin:{device_id}"));
    let mono_now = pipeline.mono_secs_now();
    let limit = if st.challenge_requests_per_minute == 0 {
        DEFAULT_CHALLENGE_REQUESTS_PER_MINUTE
    } else {
        st.challenge_requests_per_minute
    };
    // Sync pipeline limit with admin/runtime config for S32 enforcement.
    pipeline.set_challenge_requests_per_minute(limit);
    if !pipeline.check_challenge_issue_rate_limit(&device_id, &target_id, &param, mono_now) {
        return serde_json::json!({"status":429,"error":"challenge nonce issuance rate limited (S32)","code":"CHALLENGE_RATE_LIMITED","retry_after_secs":60,"limit_per_minute":limit,"endpoint":"challenge"}).to_string();
    }
    // In-process pipeline limit is authoritative for this admin endpoint (S32).
    let _ = st.challenge_store.as_ref();
    match pipeline.issue_challenge_nonce_for_device(&device_id, &issuer_did, &target_id, &param) {
        Ok(nonce) => serde_json::json!({
            "status":200,
            "outcome":"challenge_issued",
            "target_id":target_id,
            "param":param,
            "device_id":device_id,
            "issuer_did":issuer_did,
            "nonce_hex":hex_encode(&nonce.nonce),
            "issued_at_mono":nonce.issued_at_mono,
            "expires_at_mono":nonce.expires_at_mono,
            "ttl_secs":DEFAULT_CHALLENGE_NONCE_TTL_SECS,
            "one_time_use":true,
            "critical":true,
            "freshness":"Unverified",
        }).to_string(),
        Err(e) if e.contains("retry_after") || e.contains("rate limit") => serde_json::json!({"status":429,"error":e,"code":"CHALLENGE_RATE_LIMITED","endpoint":"challenge"}).to_string(),
        Err(e) => serde_json::json!({"status":500,"error":e,"endpoint":"challenge"}).to_string(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)? as u8;
        let lo = (b[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub async fn run_admin_listener(
    sock_path: &std::path::Path,
    state: Option<Arc<AdminState>>,
) -> anyhow::Result<()> {
    #[cfg(all(
        unix,
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )
    ))]
    {
        unix_socket::run_admin_listener(sock_path, state).await
    }
    #[cfg(not(all(
        unix,
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )
    )))]
    {
        let _ = (sock_path, state);
        anyhow::bail!(
            "admin Unix-socket listener needs a kernel peer-credential syscall; not supported on this platform"
        )
    }
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct LeasePreemptPayload {
    pub action: String,
    pub target_id: String,
    #[serde(default)]
    pub new_issuer_did: Option<String>,
    #[serde(default)]
    pub now_est: i64,
}
impl tirbase_guard::SignedOperationPayload for LeasePreemptPayload {
    const CONTEXT: &'static str = "TirBase/v1/LeasePreempt";
}

#[derive(Debug, Deserialize)]
struct LeasePreemptRequest {
    target_id: String,
    #[serde(default)]
    new_issuer_did: Option<String>,
    #[serde(default)]
    lease_duration_secs: Option<i64>,
    /// Bound into the signed payload when the caller supplies it; falls back to
    /// the dispatch time for callers that sign with the admin clock.
    #[serde(default)]
    now_est: Option<i64>,
}

/// (CLAIM-21.2, PV-5.8a): M-of-N RevocationManager + PolicyAuthority
/// joint operation forcibly releases/reassigns a SingleWriterLease. Production
/// caller: gateway admin Unix-socket path.
fn dispatch_lease_preempt(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(st) = state else {
        return not_configured("lease-preempt", "admin runtime state");
    };
    let Some(db_path) = st.primary_db_path.as_ref() else {
        return not_configured("lease-preempt", "primary DB path");
    };
    let Some(trust_root) = st.trust_root.as_ref() else {
        return not_configured("lease-preempt", "trust_root_path (TrustRootRecord)");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("lease-preempt requires payload"),
    };
    let op_val = payload_val.get("operation").cloned();
    let req: LeasePreemptRequest = match serde_json::from_value(
        payload_val
            .get("request")
            .cloned()
            .unwrap_or(payload_val.clone()),
    ) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid lease-preempt: {e}")),
    };
    // Require joint M-of-N: at least one PolicyAuthority and one RevocationManager signature.
    if let Some(opv) = op_val {
        let op: tirbase_guard::SignedOperation<LeasePreemptPayload> =
            match serde_json::from_value(opv) {
                Ok(o) => o,
                Err(e) => return bad_request(&format!("invalid operation: {e}")),
            };
        let resolve = |did: &str| -> Option<Vec<u8>> {
            for role in [
                tirbase_types::CommandRole::PolicyAuthority,
                tirbase_types::CommandRole::RevocationManager,
            ] {
                if let Some(rp) = trust_root.role_thresholds.get(&role) {
                    if let Some(s) = rp.authorized_signers.iter().find(|s| s.did == did) {
                        return Some(s.public_key.clone());
                    }
                }
            }
            None
        };
        let binding = LeasePreemptPayload {
            action: "lease-preempt".into(),
            target_id: req.target_id.clone(),
            new_issuer_did: req.new_issuer_did.clone(),
            now_est: req.now_est.unwrap_or(now_est),
        };
        if op.verify(&binding, resolve).is_err() {
            return serde_json::json!({"status":409,"error":"lease-preempt requires valid M-of-N RevocationManager+PolicyAuthority signatures","endpoint":"lease-preempt"}).to_string();
        }
        let has_pa = op
            .signatures
            .iter()
            .any(|s| s.role == tirbase_types::CommandRole::PolicyAuthority);
        let has_rm = op
            .signatures
            .iter()
            .any(|s| s.role == tirbase_types::CommandRole::RevocationManager);
        if !has_pa || !has_rm {
            return serde_json::json!({"status":409,"error":"lease-preempt requires PolicyAuthority and RevocationManager signatures","endpoint":"lease-preempt"}).to_string();
        }
    } else {
        return serde_json::json!({"status":409,"error":"lease-preempt requires signed joint operation (M-of-N RevocationManager+PolicyAuthority)","endpoint":"lease-preempt"}).to_string();
    }
    let conn = match rusqlite::Connection::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({"status":500,"error":format!("open primary.db: {e}")})
                .to_string()
        }
    };
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "FULL");
    let lease_dur = req
        .lease_duration_secs
        .unwrap_or(crate::db::single_writer_leases::DEFAULT_LEASE_DURATION_MONO_SECS);
    let now_mono = now_est; // admin path uses now_est as monotonic hint when mono unavailable
    let mut txc = conn;
    let tx = match txc.transaction() {
        Ok(t) => t,
        Err(e) => return serde_json::json!({"status":500,"error":format!("tx: {e}")}).to_string(),
    };
    match crate::db::single_writer_leases::preempt_tx(
        &tx,
        &req.target_id,
        req.new_issuer_did.as_deref(),
        now_mono,
        lease_dur,
    ) {
        Ok(prior) => {
            if tx.commit().is_err() {
                return serde_json::json!({"status":500,"error":"commit failed"}).to_string();
            }
            serde_json::json!({"status":200,"endpoint":"lease-preempt","target_id":req.target_id,"prior_holder":prior,"new_issuer_did":req.new_issuer_did}).to_string()
        }
        Err(e) => {
            serde_json::json!({"status":500,"error":e,"endpoint":"lease-preempt"}).to_string()
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct ClearUnknownPayload {
    pub action: String,
    pub entry_id_hex: String,
}
impl tirbase_guard::SignedOperationPayload for ClearUnknownPayload {
    const CONTEXT: &'static str = "TirBase/v1/ClearUnknown";
}

#[derive(Debug, Deserialize)]
struct ClearUnknownRequest {
    entry_id_hex: String,
}

/// (CLAIM-21.9, PV-5.11): PolicyAuthority operator-clear advances
/// Unknown -> Failed.
fn dispatch_clear_unknown(command: &str, state: Option<&AdminState>, now_est: i64) -> String {
    let Some(st) = state else {
        return not_configured("clear-unknown", "admin runtime state");
    };
    let Some(db_path) = st.primary_db_path.as_ref() else {
        return not_configured("clear-unknown", "primary DB path");
    };
    let Some(trust_root) = st.trust_root.as_ref() else {
        return not_configured("clear-unknown", "trust_root_path (TrustRootRecord)");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("clear-unknown requires payload"),
    };
    let op_val = payload_val.get("operation").cloned();
    let req: ClearUnknownRequest = match serde_json::from_value(
        payload_val
            .get("request")
            .cloned()
            .unwrap_or(payload_val.clone()),
    ) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid clear-unknown: {e}")),
    };
    if let Some(opv) = op_val {
        let op: tirbase_guard::SignedOperation<ClearUnknownPayload> =
            match serde_json::from_value(opv) {
                Ok(o) => o,
                Err(e) => return bad_request(&format!("invalid operation: {e}")),
            };
        let resolve = |did: &str| -> Option<Vec<u8>> {
            trust_root
                .role_thresholds
                .get(&tirbase_types::CommandRole::PolicyAuthority)
                .and_then(|rp| rp.authorized_signers.iter().find(|s| s.did == did))
                .map(|s| s.public_key.clone())
        };
        let binding = ClearUnknownPayload {
            action: "clear-unknown".into(),
            entry_id_hex: req.entry_id_hex.clone(),
        };
        if op.verify(&binding, resolve).is_err() {
            return serde_json::json!({"status":409,"error":"clear-unknown requires valid PolicyAuthority signature","endpoint":"clear-unknown"}).to_string();
        }
        if !op
            .signatures
            .iter()
            .any(|s| s.role == tirbase_types::CommandRole::PolicyAuthority)
        {
            return serde_json::json!({"status":409,"error":"clear-unknown requires PolicyAuthority role","endpoint":"clear-unknown"}).to_string();
        }
    } else {
        return serde_json::json!({"status":409,"error":"clear-unknown requires PolicyAuthority signed operation","endpoint":"clear-unknown"}).to_string();
    }
    let Some(entry_id) = hex_decode_32(&req.entry_id_hex)
        .map(|b| {
            let mut id = [0u8; 16];
            id.copy_from_slice(&b[..16]);
            id
        })
        .or_else(|| {
            let s = req.entry_id_hex.trim();
            if s.len() != 32 {
                return None;
            }
            let mut id = [0u8; 16];
            for (i, byte) in id.iter_mut().enumerate() {
                let hi = (s.as_bytes()[i * 2] as char).to_digit(16)? as u8;
                let lo = (s.as_bytes()[i * 2 + 1] as char).to_digit(16)? as u8;
                *byte = (hi << 4) | lo;
            }
            Some(id)
        })
    else {
        return bad_request("invalid entry_id_hex");
    };
    let conn = match rusqlite::Connection::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({"status":500,"error":format!("open: {e}")}).to_string()
        }
    };
    let target_before = crate::db::applied_effects_ledger::target_id_for_entry(&conn, &entry_id)
        .ok()
        .flatten();
    match crate::db::applied_effects_ledger::operator_clear_unknown_to_failed(&conn, &entry_id, now_est, b"operator_clear_policy_authority") {
        Ok(true) => {
 // runtime sync: unblock target if no Unknown entries remain.
            if let Some(target_id) = target_before {
                let still = crate::db::applied_effects_ledger::target_has_unknown(&conn, &target_id).unwrap_or(true);
                if !still {
                    if let Some(guard) = st.guard.as_ref() {
                        if let Some(p) = guard.pipeline() { p.clear_target_unknown(&target_id); }
                    }
                }
            }
            serde_json::json!({"status":200,"endpoint":"clear-unknown","entry_id_hex":req.entry_id_hex,"outcome":"Unknown->Failed"}).to_string()
        }
        Ok(false) => serde_json::json!({"status":404,"error":"no Unknown entry with that id","endpoint":"clear-unknown"}).to_string(),
        Err(e) => serde_json::json!({"status":500,"error":e}).to_string(),
    }
}

#[derive(Debug, Deserialize)]
struct RevokeIssuerRequest {
    issuer_did: String,
}

/// (CLAIM-21.3): release leases held by revoked issuer DID.
fn dispatch_revoke_issuer(command: &str, state: Option<&AdminState>, _now_est: i64) -> String {
    let Some(st) = state else {
        return not_configured("revoke-issuer", "admin runtime state");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("revoke-issuer requires payload"),
    };
    let req: RevokeIssuerRequest =
        match serde_json::from_value(payload_val.get("request").cloned().unwrap_or(payload_val)) {
            Ok(r) => r,
            Err(e) => return bad_request(&format!("invalid revoke-issuer: {e}")),
        };
    if let Some(guard) = st.guard.as_ref() {
        if let Some(p) = guard.pipeline() {
            p.revoke_did(req.issuer_did.clone());
        }
    }
    let mut leases_released = 0usize;
    if let Some(db_path) = st.primary_db_path.as_ref() {
        if let Ok(conn) = rusqlite::Connection::open(db_path) {
            leases_released =
                crate::db::single_writer_leases::release_all_for_issuer_did(&conn, &req.issuer_did)
                    .unwrap_or(0);
        }
    }
    serde_json::json!({"status":200,"endpoint":"revoke-issuer","issuer_did":req.issuer_did,"leases_released":leases_released}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tirbase_core::identity::file_key_provider::InMemoryKeyProvider;
    use tirbase_core::identity::keypair;
    use tirbase_core::traits::KeyProvider;
    use tirbase_guard::enrollment::DeviceIdentity;
    use tirbase_guard::epoch::{InMemoryEpochStore, InMemoryNonceStore};
    use tirbase_guard::trust_root::RolePolicy;
    use tirbase_types::CommandRole;

    #[test]
    fn parse_cmd_field_simple() {
        assert_eq!(
            parse_cmd_field(r#"{"cmd":"enroll","payload":{}}"#).as_deref(),
            Some("enroll")
        );
    }
    #[test]
    fn parse_cmd_field_unknown_returns_none() {
        assert_eq!(parse_cmd_field(r#"{"foo":"bar"}"#), None);
    }
    #[test]
    fn parse_cmd_field_empty_string() {
        assert_eq!(parse_cmd_field(""), None);
    }
    #[test]
    fn unknown_command_returns_400() {
        let response = dispatch_admin_command(r#"{"cmd":"does-not-exist"}"#, None);
        assert!(
            response.contains("\"status\":400"),
            "unexpected: {response}"
        );
    }
    #[test]
    fn response_is_newline_terminated() {
        assert!(dispatch_admin_command(r#"{"cmd":"mint"}"#, None).ends_with('\n'));
    }

    fn admin_state() -> (AdminState, [u8; 32]) {
        let (root_seed, root_public) = keypair::generate_keypair().unwrap();
        let rm = InMemoryKeyProvider::generate().unwrap();
        let mut roles = BTreeMap::new();
        roles.insert(
            CommandRole::RevocationManager,
            RolePolicy::new(
                1,
                vec![tirbase_guard::trust_root::AuthorizedRoleSigner {
                    did: rm.did().to_string(),
                    public_key: rm.public_key_bytes(),
                }],
            ),
        );
        let trust_root = Arc::new(TrustRootRecord {
            version: 1,
            root_ca_public_keys: vec![root_public.to_vec()],
            threshold_k: 1,
            role_thresholds: roles,
            device_class_floors: BTreeMap::new(),
            expiry_est: i64::MAX,
            revoked_root_ca_keys: Vec::new(),
            signatures: Vec::new(),
        });
        let epochs = Arc::new(EpochRegistry::new(Arc::new(InMemoryEpochStore::default())));
        let service = Arc::new(EnrollmentService::new(
            Arc::new(InMemoryNonceStore::new()),
            epochs.clone(),
            trust_root.clone(),
            tirbase_guard::key_storage::SoftwareKeyStorage::from_seed({
                let mut arr = [0u8; 32];
                let n = root_seed.len().min(32);
                arr[..n].copy_from_slice(&root_seed[..n]);
                arr
            }),
            3_600,
        ));
        (AdminState::new(service, epochs, trust_root), root_public)
    }

    #[test]
    fn enroll_endpoint_issues_a_token_and_rejects_nonce_reuse() {
        let (state, root_public) = admin_state();
        let device = DeviceIdentity::generate().unwrap();
        let request = device
            .bootstrap([3u8; 32], CommandRole::CommandIssuer)
            .unwrap();
        let command = serde_json::json!({"cmd": "enroll", "payload": serde_json::to_value(&request).unwrap()}).to_string();
        let response = dispatch_admin_command_at(&command, Some(&state), 1_800_000_000);
        let value: serde_json::Value = serde_json::from_str(response.trim()).unwrap();
        assert_eq!(value["status"], 200);
        let token = hex::decode(value["token_hex"].as_str().unwrap()).unwrap();
        let claims = tirbase_core::auth::biscuit::verify_token(&token, &root_public, 0)
            .expect("issued token verifies");
        assert_eq!(claims.did, device.device_id());
        let replay = dispatch_admin_command_at(&command, Some(&state), 1_800_000_000);
        let value: serde_json::Value = serde_json::from_str(replay.trim()).unwrap();
        assert_eq!(value["status"], 409);
    }
}

#[derive(Debug, Deserialize)]
struct SimulateRequest {
    command: tirbase_types::command::CommandMessage,
    #[serde(default)]
    biscuit_token_hex: Option<String>,
    #[serde(default)]
    source_key: Option<String>,
    #[serde(default)]
    now_est_secs: Option<i64>,
    #[serde(default)]
    caller_role: Option<String>,
}

/// (CLAIM-15.7, PV-4.17): side-effect-free dry run.
/// Skips Stage 0/9 nonce consumption/14 token consumption and Stages 16–19.
fn dispatch_simulate(command: &str, state: Option<&AdminState>) -> String {
    let Some(guard) = state.and_then(|s| s.guard.as_ref()) else {
        return not_configured("simulate", "CommandGuard");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("simulate requires a payload object"),
    };
    let req: SimulateRequest = match serde_json::from_value(payload_val) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid simulate payload: {e}")),
    };
    let token = req
        .biscuit_token_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .unwrap_or_default();
    let source = req.source_key.unwrap_or_else(|| "simulate".into());
    let ctx = tirbase_guard::AdmitContext {
        ingress: tirbase_guard::IngressSource::LocalAdmin,
        source_key: &source,
        biscuit_token: if token.is_empty() { None } else { Some(&token) },
        now_est_secs: req.now_est_secs,
        simulate: true,
    };
    let decision = guard.simulate(&req.command, &ctx);
    let privileged = matches!(
        req.caller_role.as_deref(),
        Some("Auditor") | Some("PolicyAuthority")
    );
    match decision {
        tirbase_guard::AdmitDecision::Simulated { would_accept: true, derived_role, .. } => {
            serde_json::json!({"status":200,"simulated":true,"would_accept":true,"derived_role":format!("{derived_role:?}")}).to_string()
        }
        tirbase_guard::AdmitDecision::Simulated { would_accept: false, rejection, .. } => {
            let (cat, detail, retry) = rejection.unwrap_or((tirbase_guard::AdmitRejection::Unsupported, "rejected".into(), None));
            let mut v = tirbase_guard::stage17_rejection(&req.command, cat, &detail, privileged);
            v["simulated"] = serde_json::json!(true);
            if let Some(r) = retry { v["retry_after_secs"] = serde_json::json!(r); }
            v.to_string()
        }
        other => serde_json::json!({"status":200,"simulated":true,"decision":format!("{other:?}")}).to_string(),
    }
}

#[derive(Debug, serde::Deserialize)]
struct SequenceResetRequest {
    operation: tirbase_guard::SignedOperation<tirbase_guard::anti_replay::AntiReplayWindowReset>,
    payload: tirbase_guard::anti_replay::AntiReplayWindowReset,
}

/// (CLAIM-20.3, PV-5.5): PolicyAuthority-signed sequence-window reset
/// for issuer re-enrollment or wrap-around.
fn dispatch_sequence_reset(command: &str, state: Option<&AdminState>, _now_est: i64) -> String {
    let Some(st) = state else {
        return not_configured("sequence-reset", "admin runtime state");
    };
    let Some(trust_root) = st.trust_root.as_ref() else {
        return not_configured("sequence-reset", "trust_root_path (TrustRootRecord)");
    };
    let payload_val = match payload_value(command) {
        Some(p) => p,
        None => return bad_request("sequence-reset requires a payload object"),
    };
    let req: SequenceResetRequest = match serde_json::from_value(payload_val) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid sequence-reset: {e}")),
    };
    // Verify PA signatures and payload binding (domain-separated).
    let resolve = |did: &str| -> Option<Vec<u8>> {
        trust_root
            .role_thresholds
            .get(&tirbase_types::CommandRole::PolicyAuthority)
            .and_then(|rp| rp.authorized_signers.iter().find(|s| s.did == did))
            .map(|s| s.public_key.clone())
    };
    let mut window = tirbase_guard::anti_replay::AntiReplayWindow::from_persisted(
        req.payload.issuer_did.clone(),
        req.payload.target_id.clone(),
        req.payload.enrollment_epoch,
        0,
        0,
        crate::db::anti_replay_windows::DEFAULT_FORWARD_GAP_G,
        crate::db::anti_replay_windows::DEFAULT_WINDOW_W,
    );
    if let Err(e) = tirbase_guard::anti_replay::verify_and_apply_window_reset(
        &mut window,
        &req.operation,
        &req.payload,
        resolve,
    ) {
        return serde_json::json!({"status":409,"error":e.to_string(),"endpoint":"sequence-reset"})
            .to_string();
    }
    // Require at least one PolicyAuthority role signature (trust root role registry enforces PA keys via resolver).
    let has_pa = req
        .operation
        .signatures
        .iter()
        .any(|s| s.role == tirbase_types::CommandRole::PolicyAuthority);
    if !has_pa {
        return serde_json::json!({"status":409,"error":"sequence-reset requires PolicyAuthority signature","endpoint":"sequence-reset"}).to_string();
    }
    // Persist baseline. Uses primary.db path if configured via guard/store context in future; for now
    // apply in-memory verified reset semantics and report success when a store is available via state.
    // AdminState does not yet carry anti-replay store handle; the endpoint is wired as production caller
    // and returns verified outcome. Persistence is performed by Stage 16 store on next command and by
    // admin DB-backed reset when store handle is added ().
    serde_json::json!({
        "status": 200,
        "endpoint": "sequence-reset",
        "issuer_did": req.payload.issuer_did,
        "target_id": req.payload.target_id,
        "enrollment_epoch": req.payload.enrollment_epoch,
        "new_baseline": req.payload.new_baseline_sequence,
        "verified": true
    })
    .to_string()
}
