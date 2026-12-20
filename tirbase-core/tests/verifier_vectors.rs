// SPDX-License-Identifier: AGPL-3.0-only

use serde::Deserialize;
use tirbase_core::identity::keypair;

#[derive(Deserialize)]
struct Vector {
    name: String,
    public_key: String,
    message: String,
    signature: String,
    expected: bool,
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

#[test]
fn shared_ed25519_vectors() {
    let data = include_str!("../../tirbase-verifier/test-vectors/ed25519.json");
    let vectors: Vec<Vector> = serde_json::from_str(data).unwrap();
    for v in vectors {
        let pk = hex_decode(&v.public_key);
        let msg = hex_decode(&v.message);
        let sig = hex_decode(&v.signature);
        let pk_arr: [u8; 32] = pk.as_slice().try_into().unwrap_or([0u8; 32]);
        let sig_arr: Option<[u8; 64]> = sig.as_slice().try_into().ok();
        let ok = if let Some(s) = sig_arr {
            let signature = tirbase_core::crdt::delta::Ed25519Signature::from_bytes(s);
            keypair::verify(&pk_arr, &msg, &signature).is_ok()
        } else {
            false
        };
        // If public key length is wrong, verify should fail.
        let got = if pk.len() == 32 { ok } else { false };
        assert_eq!(got, v.expected, "vector {}", v.name);
    }
}
