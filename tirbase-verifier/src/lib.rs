#![no_std]
extern crate alloc;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_key.try_into().unwrap_or(&[0u8; 32])) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

pub struct ReplayState {
    pub entries: [u64; 256],
    pub count: usize,
}

impl ReplayState {
    pub const fn new() -> Self {
        Self { entries: [0; 256], count: 0 }
    }
}
