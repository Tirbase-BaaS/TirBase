// SPDX-License-Identifier: AGPL-3.0-only

//! P025 key-storage trait tests.

use std::sync::Arc;

use tirbase_guard::enrollment::EnrollmentService;
use tirbase_guard::epoch::InMemoryNonceStore;
use tirbase_guard::epoch::{EpochRegistry, InMemoryEpochStore};
use tirbase_guard::key_storage::{KeyStorage, MockKeyStorage, SoftwareKeyStorage};
use tirbase_guard::trust_root::TrustRootRecord;

#[test]
fn software_key_storage_signs_and_redacts() {
    let storage = SoftwareKeyStorage::from_seed([7u8; 32]);
    let sig = KeyStorage::sign(&storage, b"payload").expect("sign");
    assert_eq!(sig.key_type(), tirbase_types::DeviceKeyType::Ed25519);
    let rendered = format!("{storage:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&hex::encode([7u8; 32])));
}

#[test]
fn software_key_storage_mints_token_without_exposing_raw_key() {
    let storage = SoftwareKeyStorage::from_seed([9u8; 32]);
    let token = storage
        .mint_token("did:key:zTest", "admin", 3600, false)
        .expect("mint");
    assert!(!token.is_empty());
    let pk = storage.public_key_bytes();
    let claims = tirbase_core::auth::biscuit::verify_token(&token, &pk, 0).expect("verify");
    assert_eq!(claims.did, "did:key:zTest");
}

#[test]
fn mock_key_storage_proves_guard_needs_no_raw_key() {
    let (priv_key, _pub_key) = tirbase_core::identity::keypair::generate_keypair().unwrap();
    let canned = tirbase_core::auth::biscuit::create_token(
        "did:key:zMock",
        "admin",
        3600,
        &priv_key,
        false,
    )
    .expect("token");

    let mock = MockKeyStorage::new()
        .with_public_key(vec![0u8; 32])
        .with_token(canned.clone());

    let nonces = Arc::new(InMemoryNonceStore::new());
    let epochs = Arc::new(EpochRegistry::new(Arc::new(InMemoryEpochStore::default())));
    let trust_root = Arc::new(TrustRootRecord {
        version: 1,
        root_ca_public_keys: vec![vec![0u8; 32]],
        threshold_k: 1,
        role_thresholds: std::collections::BTreeMap::new(),
        device_class_floors: std::collections::BTreeMap::new(),
        expiry_est: i64::MAX,
        revoked_root_ca_keys: Vec::new(),
        signatures: Vec::new(),
    });
    let service = EnrollmentService::new(nonces, epochs, trust_root, mock, 3_600);
    let _ = service.token_ttl_secs();
}

#[cfg(feature = "tpm2")]
#[test]
fn tpm2_key_storage_stub_builds_behind_feature_flag() {
    use tirbase_guard::key_storage::Tpm2KeyStorage;
    let storage = Tpm2KeyStorage::new("did:key:tpm");
    assert!(storage.sign(b"x").is_err());
    assert!(storage.mint_token("d", "r", 3600, false).is_err());
}

#[cfg(feature = "pkcs11")]
#[test]
fn pkcs11_key_storage_stub_builds_behind_feature_flag() {
    use secrecy::SecretString;
    use tirbase_guard::key_storage::Pkcs11KeyStorage;
    let storage = Pkcs11KeyStorage::new(7, SecretString::from("1234".to_string()));
    assert!(storage.sign(b"x").is_err());
    let rendered = format!("{storage:?}");
    assert!(!rendered.contains("1234"));
}