// SPDX-License-Identifier: AGPL-3.0-only

//! Persistent replay state with power-loss tolerance (no_std).

pub const MAGIC: u32 = 0x5449_5242;
pub const SLOT_SIZE: usize = 36;
pub const SLOT_COUNT: usize = 2;
pub const FLASH_SIZE: usize = SLOT_SIZE * SLOT_COUNT;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReplayState {
    pub issuer_id: [u8; 16],
    pub highest_seen: u64,
    pub write_count: u32,
}

impl ReplayState {
    pub const fn empty() -> Self {
        Self {
            issuer_id: [0u8; 16],
            highest_seen: 0,
            write_count: 0,
        }
    }
}

fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn slot_valid(slot: &[u8]) -> bool {
    if slot.len() < SLOT_SIZE {
        return false;
    }
    let magic = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
    if magic != MAGIC {
        return false;
    }
    let crc = u16::from_le_bytes([slot[32], slot[33]]);
    crc == crc16(&slot[4..32])
}

fn decode_slot(slot: &[u8]) -> Option<ReplayState> {
    if !slot_valid(slot) {
        return None;
    }
    let mut issuer = [0u8; 16];
    issuer.copy_from_slice(&slot[4..20]);
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&slot[20..28]);
    let highest_seen = u64::from_le_bytes(seq_bytes);
    let mut wc_bytes = [0u8; 4];
    wc_bytes.copy_from_slice(&slot[28..32]);
    let write_count = u32::from_le_bytes(wc_bytes);
    Some(ReplayState {
        issuer_id: issuer,
        highest_seen,
        write_count,
    })
}

fn encode_slot(state: &ReplayState, slot: &mut [u8]) {
    // payload first
    slot[4..20].copy_from_slice(&state.issuer_id);
    slot[20..28].copy_from_slice(&state.highest_seen.to_le_bytes());
    slot[28..32].copy_from_slice(&state.write_count.to_le_bytes());
    let crc = crc16(&slot[0..32]);
    // crc written before magic
    slot[32..34].copy_from_slice(&crc.to_le_bytes());
    slot[34..36].fill(0);
    // magic last
    slot[0..4].copy_from_slice(&MAGIC.to_le_bytes());
}

/// Load the highest valid replay state from flash. Returns None if no valid slot.
pub fn load(flash: &[u8; FLASH_SIZE]) -> Option<ReplayState> {
    let mut best: Option<ReplayState> = None;
    for i in 0..SLOT_COUNT {
        let start = i * SLOT_SIZE;
        let slot = &flash[start..start + SLOT_SIZE];
        if let Some(st) = decode_slot(slot) {
            match &best {
                None => best = Some(st),
                Some(b) => {
                    if st.highest_seen > b.highest_seen
                        || (st.highest_seen == b.highest_seen
                            && st.write_count > b.write_count)
                    {
                        best = Some(st);
                    }
                }
            }
        }
    }
    best
}

/// Choose the slot index with the lowest write count (wear-aware).
pub fn choose_slot(flash: &[u8; FLASH_SIZE]) -> usize {
    let mut best_idx = 0usize;
    let mut best_wc = u32::MAX;
    for i in 0..SLOT_COUNT {
        let start = i * SLOT_SIZE;
        let slot = &flash[start..start + SLOT_SIZE];
        let wc = decode_slot(slot).map(|s| s.write_count).unwrap_or(0);
        if wc < best_wc {
            best_wc = wc;
            best_idx = i;
        }
    }
    best_idx
}

/// Commit a new state to flash with crash-safe ordering.
/// Writes payload, crc, then magic last. Returns the number of bytes written.
pub fn commit(flash: &mut [u8; FLASH_SIZE], state: &ReplayState) -> usize {
    let idx = choose_slot(flash);
    let start = idx * SLOT_SIZE;
    // clear slot first
    for b in &mut flash[start..start + SLOT_SIZE] {
        *b = 0;
    }
    // prepare new state with incremented write count
    let mut new_state = *state;
    // determine next write count
    let prev_wc = decode_slot(&flash[start..start + SLOT_SIZE])
        .map(|s| s.write_count)
        .unwrap_or(0);
    new_state.write_count = prev_wc.saturating_add(1);
    // write payload fields
    let mut written = 0usize;
    // issuer
    for (i, byte) in new_state.issuer_id.iter().enumerate() {
        flash[start + 4 + i] = *byte;
        written += 1;
    }
    // highest_seen
    for (i, byte) in new_state.highest_seen.to_le_bytes().iter().enumerate() {
        flash[start + 20 + i] = *byte;
        written += 1;
    }
    // write_count
    for (i, byte) in new_state.write_count.to_le_bytes().iter().enumerate() {
        flash[start + 28 + i] = *byte;
        written += 1;
    }
    // crc
    let crc = crc16(&flash[start + 4..start + 32]);
    flash[start + 32] = (crc & 0xFF) as u8;
    flash[start + 33] = (crc >> 8) as u8;
    written += 2;
    // magic last
    for (i, byte) in MAGIC.to_le_bytes().iter().enumerate() {
        flash[start + i] = *byte;
        written += 1;
    }
    written
}

/// Simulated power cut during commit: write only `cut_after` bytes of the slot.
pub fn commit_cut(
    flash: &mut [u8; FLASH_SIZE],
    state: &ReplayState,
    cut_after: usize,
) -> usize {
    let idx = choose_slot(flash);
    let start = idx * SLOT_SIZE;
    for b in &mut flash[start..start + SLOT_SIZE] {
        *b = 0;
    }
    let mut new_state = *state;
    let prev_wc = 0u32;
    new_state.write_count = prev_wc.saturating_add(1);

    // full intended bytes
    let mut buf = [0u8; SLOT_SIZE];
    buf[4..20].copy_from_slice(&new_state.issuer_id);
    buf[20..28].copy_from_slice(&new_state.highest_seen.to_le_bytes());
    buf[28..32].copy_from_slice(&new_state.write_count.to_le_bytes());
    let crc = crc16(&buf[4..32]);
    buf[32..34].copy_from_slice(&crc.to_le_bytes());
    buf[0..4].copy_from_slice(&MAGIC.to_le_bytes());

    let n = cut_after.min(SLOT_SIZE);
    for i in 0..n {
        flash[start + i] = buf[i];
    }
    n
}

/// Conservative recovery: is seq a replay given loaded state?
pub fn is_replay(flash: &[u8; FLASH_SIZE], seq: u64) -> bool {
    match load(flash) {
        None => true, // fail closed
        Some(st) => seq <= st.highest_seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_flash_with(state: ReplayState) -> [u8; FLASH_SIZE] {
        let mut flash = [0u8; FLASH_SIZE];
        // commit to slot 0
        let mut s = state;
        s.write_count = 1;
        // write manually using commit
        let _ = commit(&mut flash, &s);
        flash
    }

    #[test]
    fn cut_at_every_step_never_accepts_replay() {
        let old_state = ReplayState {
            issuer_id: [1u8; 16],
            highest_seen: 5,
            write_count: 1,
        };
        let flash0 = make_flash_with(old_state);
        let new_state = ReplayState {
            issuer_id: [1u8; 16],
            highest_seen: 10,
            write_count: 2,
        };

        for cut in 0..=SLOT_SIZE {
            let mut flash = flash0;
            commit_cut(&mut flash, &new_state, cut);
            // seq 5 was already accepted; must remain a replay (or fail closed)
            assert!(
                is_replay(&flash, 5),
                "cut at {} allowed replay of seq 5",
                cut
            );
        }
    }

    #[test]
    fn normal_commit_round_trips() {
        let mut flash = [0u8; FLASH_SIZE];
        let st = ReplayState {
            issuer_id: [2u8; 16],
            highest_seen: 7,
            write_count: 0,
        };
        commit(&mut flash, &st);
        let loaded = load(&flash).unwrap();
        assert_eq!(loaded.highest_seen, 7);
        assert!(is_replay(&flash, 7));
        assert!(!is_replay(&flash, 8));
    }
}
