// SPDX-License-Identifier: AGPL-3.0-only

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
        Self {
            entries: [0; 256],
            count: 0,
        }
    }
}

impl Default for ReplayState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vector {
        name: alloc::string::String,
        public_key: alloc::string::String,
        message: alloc::string::String,
        signature: alloc::string::String,
        expected: bool,
    }

    fn hex_decode(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
            .collect()
    }

    #[test]
    fn shared_vectors() {
        let data = include_str!("../test-vectors/ed25519.json");
        let vectors: alloc::vec::Vec<Vector> = serde_json::from_str(data).unwrap();
        for v in vectors {
            let pk = hex_decode(&v.public_key);
            let msg = hex_decode(&v.message);
            let sig = hex_decode(&v.signature);
            let got = verify_ed25519(&pk, &msg, &sig);
            assert_eq!(got, v.expected, "vector {}", v.name);
        }
    }
}

pub mod replay;
