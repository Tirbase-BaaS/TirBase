// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::sunspec_codec::{decode_models, encode_models, read_point, write_point};

fuzz_target!(|data: &[u8]| {
    // Interpret the fuzz input as big-endian u16 registers.
    let registers: Vec<u16> = data
        .chunks(2)
        .map(|chunk| {
            if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                chunk[0] as u16
            }
        })
        .collect();

    if let Ok(models) = decode_models(&registers) {
        for model in &models {
            for offset in 0..=model.registers.len() {
                let _ = read_point(model, offset);
            }
            let mut mutable = model.clone();
            for offset in 0..=model.registers.len() {
                let _ = write_point(&mut mutable, offset, 0);
            }
        }
        let _ = encode_models(&models);
    }
});