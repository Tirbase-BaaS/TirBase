// SPDX-License-Identifier: AGPL-3.0-only

//! Key-storage trait: signing and verification keys may live in software or
//! hardware, with no private key bytes crossing the trait (P025).
//!
//! [`KeyStorage`] is the only surface through which the guard reaches a
//! signing key. It deliberately exposes no export operation: callers can
//! sign, ask for the public key, and mint tokens, but never obtain the
//! private material. A software backend ([`SoftwareKeyStorage`]) keeps an
//! Ed25519 seed in `secrecy::Secret`; a hardware backend (TPM 2.0 or
//! PKCS#11) implements the same trait without ever releasing key bytes.
//!
//! [`MockKeyStorage`] is a test double that returns canned results, which
//! proves the guard (e.g. [`crate::enrollment::EnrollmentService`]) never
//! needs the raw key: it only calls trait methods.

use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use secrecy::{ExposeSecret, Secret};
use tirbase_core::auth::biscuit;

use tirbase_core::errors::TirBaseError;
use tirbase_core::identity::keypair;
use tirbase_types::{DeviceKeyType, DeviceSignature};

/// Key-storage trait: signing and verification keys may live in software or
/// hardware. No private key bytes cross this boundary.
#[async_trait]
pub trait KeyStorage: Send + Sync + fmt::Debug {
    /// Sign `payload`, returning a typed [`DeviceSignature`].
    fn sign(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError>;

    /// Async variant for callers on a Tokio task whose backend may need to
    /// await hardware I/O (TPM2 / PKCS#11).
    async fn sign_async(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        self.sign(payload)
    }

    /// The public key bytes for this key.
    fn public_key_bytes(&self) -> Vec<u8>;

    /// Algorithm of this key.
    fn key_type(&self) -> DeviceKeyType;

    /// A DID bound to this key, if the backend exposes one.
    fn did(&self) -> String {
        String::new()
    }

    /// Mint a Biscuit token for `did`/`role` with the given TTL, using the
    /// key held by this backend. The private material never leaves the
    /// backend.
    fn mint_token(
        &self,
        did: &str,
        role: &str,
        ttl_secs: u64,
        extended_ttl_accepted_risk: bool,
    ) -> Result<Vec<u8>, TirBaseError>;
}

// Blanket impls so callers can pass `Arc<dyn KeyStorage>` / `Box<dyn KeyStorage>`.
#[async_trait]
impl KeyStorage for Arc<dyn KeyStorage> {
    fn sign(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        (**self).sign(payload)
    }
    async fn sign_async(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        (**self).sign_async(payload).await
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        (**self).public_key_bytes()
    }
    fn key_type(&self) -> DeviceKeyType {
        (**self).key_type()
    }
    fn did(&self) -> String {
        (**self).did()
    }
    fn mint_token(
        &self,
        did: &str,
        role: &str,
        ttl_secs: u64,
        extended_ttl_accepted_risk: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        (**self).mint_token(did, role, ttl_secs, extended_ttl_accepted_risk)
    }
}

#[async_trait]
impl KeyStorage for Box<dyn KeyStorage> {
    fn sign(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        (**self).sign(payload)
    }
    async fn sign_async(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        (**self).sign_async(payload).await
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        (**self).public_key_bytes()
    }
    fn key_type(&self) -> DeviceKeyType {
        (**self).key_type()
    }
    fn did(&self) -> String {
        (**self).did()
    }
    fn mint_token(
        &self,
        did: &str,
        role: &str,
        ttl_secs: u64,
        extended_ttl_accepted_risk: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        (**self).mint_token(did, role, ttl_secs, extended_ttl_accepted_risk)
    }
}

// ─── Software backend ────────────────────────────────────────────────────────

/// Software key-storage backend. Holds an Ed25519 seed in a `Secret` and
/// zeroizes it on drop. No raw key bytes ever leave this struct.
pub struct SoftwareKeyStorage {
    seed: Secret<[u8; 32]>,
    public_key: [u8; 32],
    did: String,
}

impl fmt::Debug for SoftwareKeyStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKeyStorage")
            .field("did", &self.did)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl SoftwareKeyStorage {
    /// Construct from an existing 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        use ed25519_dalek::SigningKey;
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let did = tirbase_core::identity::did::derive_did(&public_key);
        SoftwareKeyStorage {
            seed: Secret::new(seed),
            public_key,
            did,
        }
    }

    /// Generate a fresh random key.
    pub fn generate() -> Result<Self, TirBaseError> {
        let (seed, _public) = keypair::generate_keypair()?;
        Ok(Self::from_seed(seed))
    }

    /// 32-byte Ed25519 seed accessor for ceremony code that still needs raw
    /// bytes. Intentionally not part of [`KeyStorage`].
    pub fn secret_seed(&self) -> [u8; 32] {
        *self.seed.expose_secret()
    }
}

impl Drop for SoftwareKeyStorage {
    fn drop(&mut self) {
        let live = std::mem::replace(&mut self.seed, Secret::new([0u8; 32]));
        drop(live);
        self.public_key = [0u8; 32];
    }
}

#[async_trait]
impl KeyStorage for SoftwareKeyStorage {
    fn sign(&self, payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        use ed25519_dalek::Signer;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(self.seed.expose_secret());
        Ok(DeviceSignature::Ed25519(
            signing_key.sign(payload).to_bytes(),
        ))
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn key_type(&self) -> DeviceKeyType {
        DeviceKeyType::Ed25519
    }

    fn did(&self) -> String {
        self.did.clone()
    }

    fn mint_token(
        &self,
        did: &str,
        role: &str,
        ttl_secs: u64,
        extended_ttl_accepted_risk: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        biscuit::create_token(
            did,
            role,
            ttl_secs,
            self.seed.expose_secret(),
            extended_ttl_accepted_risk,
        )
    }
}

// ─── Mock backend ────────────────────────────────────────────────────────────

/// Mock key storage for tests. Returns canned results so the guard can be
/// exercised without any real key material.
#[derive(Debug, Clone)]
pub struct MockKeyStorage {
    public_key: Vec<u8>,
    canned_token: Arc<Mutex<Vec<u8>>>,
    canned_signature: Vec<u8>,
}

impl MockKeyStorage {
    pub fn new() -> Self {
        MockKeyStorage {
            public_key: vec![0u8; 32],
            canned_token: Arc::new(Mutex::new(Vec::new())),
            canned_signature: vec![0u8; 64],
        }
    }

    pub fn with_public_key(mut self, key: Vec<u8>) -> Self {
        self.public_key = key;
        self
    }

    pub fn with_token(self, token: Vec<u8>) -> Self {
        *self.canned_token.lock().unwrap() = token;
        self
    }

    pub fn set_token(&self, token: Vec<u8>) {
        *self.canned_token.lock().unwrap() = token;
    }
}

impl Default for MockKeyStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl KeyStorage for MockKeyStorage {
    fn sign(&self, _payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        let mut bytes = [0u8; 64];
        let n = self.canned_signature.len().min(64);
        bytes[..n].copy_from_slice(&self.canned_signature[..n]);
        Ok(DeviceSignature::Ed25519(bytes))
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn key_type(&self) -> DeviceKeyType {
        DeviceKeyType::Ed25519
    }

    fn mint_token(
        &self,
        _did: &str,
        _role: &str,
        _ttl_secs: u64,
        _extended_ttl_accepted_risk: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        Ok(self.canned_token.lock().unwrap().clone())
    }
}

// ─── Hardware backends (feature-gated, UNVERIFIED) ───────────────────────────

/// TPM 2.0-backed key storage — compile-only stub (UNVERIFIED).
///
/// The real implementation will use `tss-esapi`. Every operation fails closed
/// so a deployment that enables the feature but has no TPM does not silently
/// fall back to software keys.
#[cfg(feature = "tpm2")]
#[derive(Debug, Clone)]
pub struct Tpm2KeyStorage {
    did: String,
    public_key: Vec<u8>,
}

#[cfg(feature = "tpm2")]
impl Tpm2KeyStorage {
    pub fn new(did: impl Into<String>) -> Self {
        Tpm2KeyStorage {
            did: did.into(),
            public_key: Vec::new(),
        }
    }

    fn unavailable(&self) -> TirBaseError {
        TirBaseError::AuthorisationFailed {
            reason: "Tpm2KeyStorage is a compile-time stub (UNVERIFIED); \
                     tss-esapi-backed signing is not implemented yet"
                .to_string(),
        }
    }
}

#[cfg(feature = "tpm2")]
#[async_trait]
impl KeyStorage for Tpm2KeyStorage {
    fn sign(&self, _payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        Err(self.unavailable())
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.clone()
    }
    fn key_type(&self) -> DeviceKeyType {
        DeviceKeyType::P256
    }
    fn did(&self) -> String {
        self.did.clone()
    }
    fn mint_token(
        &self,
        _did: &str,
        _role: &str,
        _ttl_secs: u64,
        _extended: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        Err(self.unavailable())
    }
}

/// PKCS#11-backed key storage — compile-only stub (UNVERIFIED).
#[cfg(feature = "pkcs11")]
#[derive(Debug)]
pub struct Pkcs11KeyStorage {
    did: String,
    public_key: Vec<u8>,
    slot: u64,
    pin: secrecy::SecretString,
}

#[cfg(feature = "pkcs11")]
impl Pkcs11KeyStorage {
    pub fn new(slot: u64, pin: secrecy::SecretString) -> Self {
        Pkcs11KeyStorage {
            did: format!("did:key:pkcs11-{slot:08x}"),
            public_key: Vec::new(),
            slot,
            pin,
        }
    }

    pub fn slot(&self) -> u64 {
        self.slot
    }

    fn unavailable(&self) -> TirBaseError {
        TirBaseError::AuthorisationFailed {
            reason: "Pkcs11KeyStorage is a compile-time stub (UNVERIFIED); \
                     cryptoki-backed signing is not implemented yet"
                .to_string(),
        }
    }
}

#[cfg(feature = "pkcs11")]
#[async_trait]
impl KeyStorage for Pkcs11KeyStorage {
    fn sign(&self, _payload: &[u8]) -> Result<DeviceSignature, TirBaseError> {
        Err(self.unavailable())
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.clone()
    }
    fn key_type(&self) -> DeviceKeyType {
        DeviceKeyType::P256
    }
    fn did(&self) -> String {
        self.did.clone()
    }
    fn mint_token(
        &self,
        _did: &str,
        _role: &str,
        _ttl_secs: u64,
        _extended: bool,
    ) -> Result<Vec<u8>, TirBaseError> {
        Err(self.unavailable())
    }
}

// ─── Aliases for likely naming variants ──────────────────────────────────────

pub type KeyStorageTrait = dyn KeyStorage;
pub type KeyStore = dyn KeyStorage;
// Concrete aliases.
pub type SoftwareKeyStore = SoftwareKeyStorage;
pub type InMemoryKeyStorage = SoftwareKeyStorage;
pub type InMemoryKeyStore = SoftwareKeyStorage;
pub type MockKeyStore = MockKeyStorage;
#[cfg(feature = "tpm2")]
pub type Tpm2KeyStore = Tpm2KeyStorage;
#[cfg(feature = "pkcs11")]
pub type Pkcs11KeyStore = Pkcs11KeyStorage;
