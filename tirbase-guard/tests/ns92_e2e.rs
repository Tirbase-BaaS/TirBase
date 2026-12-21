// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Cursor;

use tirbase_core::identity::file_key_provider::InMemoryKeyProvider;
use tirbase_core::traits::KeyProvider;
use tirbase_guard::commit::{
    commit_dispatch_finalize, EffectTerminalState, FinalizeContext, Stage16Store,
};
use tirbase_guard::driver_proxy::DriverProxy;
use tirbase_guard::epoch::{EpochRegistry, InMemoryEpochStore};
use tirbase_guard::{sign_command, single_target_guard};
use tirbase_types::command::CommandMessage;
use tirbase_types::{CommandRole, DeviceSignature, Did, FixedPointValue, TargetId, UNIT_PERCENT};

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

#[derive(Debug, Default)]
struct MemStore {
    leases: Mutex<BTreeMap<String, String>>,
    effects: Mutex<HashSet<[u8; 16]>>,
}

impl Stage16Store for MemStore {
    fn commit_actuating(
        &self,
        req: &tirbase_guard::commit::Stage16Request<'_>,
    ) -> Result<(), tirbase_guard::commit::Stage16Error> {
        let cmd = req.cmd;
        let mut leases = self.leases.lock().unwrap();
        if let Some(h) = leases.get(cmd.target_id.as_str()) {
            if h != cmd.issuer_did.as_str() {
                return Err(tirbase_guard::commit::Stage16Error::LeaseHeld { holder: h.clone() });
            }
        }
        leases.insert(
            cmd.target_id.as_str().to_string(),
            cmd.issuer_did.as_str().to_string(),
        );
        drop(leases);
        self.effects.lock().unwrap().insert(req.entry_id);
        Ok(())
    }
    fn finalize_terminal(
        &self,
        _entry_id: &[u8; 16],
        target_id: &str,
        _issuer_did: &str,
        _state: EffectTerminalState,
        _completion_ts: i64,
        _driver_response: Option<&[u8]>,
    ) -> Result<(), String> {
        self.leases.lock().unwrap().remove(target_id);
        Ok(())
    }
}

#[test]
fn ns92_signed_command_to_complete() {
    let issuer = InMemoryKeyProvider::generate().unwrap();
    let target = TargetId::new("pump-1");
    let device_id = "did:key:zDeviceLocal".to_string();
    let registry = std::sync::Arc::new(EpochRegistry::new(std::sync::Arc::new(
        InMemoryEpochStore::default(),
    )));
    registry.ensure_enrolled(&device_id, 1_000).unwrap();
    let _guard = single_target_guard(registry, target.clone(), device_id);

    let mut cmd = CommandMessage {
        issuer_did: Did::new(issuer.did()),
        role: CommandRole::CommandIssuer,
        target_id: target,
        param: "speed".to_string(),
        desired_state: FixedPointValue::new(500, -1, UNIT_PERCENT),
        sequence_number: 1,
        idempotency_key: [1u8; 16],
        expiry_est: 9_999_999_999,
        policy_version: 1,
        enrollment_epoch: 0,
        challenge_nonce: None,
        co_signatures: Vec::new(),
        signature: DeviceSignature::Ed25519([0u8; 64]),

        authorization_token: Vec::new(),
    };
    sign_command(&mut cmd, &issuer).unwrap();

    let frame = tirbase_guard::derived_frame_for_command(&cmd);
    let mut wire = Vec::new();
    let mut proxy = DriverProxy::new(Cursor::new(&mut wire));
    let mut reader = Cursor::new(b"OK".to_vec());

    let store = MemStore::default();
    let entry_id = [7u8; 16];
    let ctx = FinalizeContext {
        entry_id,
        actuating_ts: 1_000,
        now_est: 1_000,
        now_mono_secs: 1_000,
        completion_ts: 1_000,
    };

    let v = commit_dispatch_finalize(&store, &cmd, ctx, &mut proxy, &frame, &mut reader);
    assert_eq!(
        wire, frame,
        "driver adapter must receive permit-derived frame"
    );
    assert_eq!(
        v.get("terminal_state")
            .and_then(|x| x.as_str())
            .unwrap_or(""),
        "Complete"
    );
}
