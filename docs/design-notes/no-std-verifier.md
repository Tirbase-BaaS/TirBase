# Design Note — no_std Verifier for Signed Commands (UNVERIFIED DRAFT)

Status: design note only. No code. Target numbers are placeholders to be
measured later.

## Context

Some deployments run on small microcontrollers with no standard library. A
no_std verifier can check signed commands on such devices. It must fit a
small memory budget, store keys safely, keep replay state in flash, and
survive power loss.

## Memory budget (target, to be measured)

- Total RAM budget: 8 KiB.
- Verifier working memory: 2 KiB.
- Key storage: 1 KiB.
- Replay state cache (RAM): 512 bytes.
- Stack and runtime overhead: 4 KiB.
- These numbers are targets. They must be measured on the target board.

## Key storage

- Keys are stored in a read-only flash page or OTP memory.
- The verifier never writes keys at runtime.
- Key material is not copied into mutable RAM unless needed for verification.
- A missing or corrupted key causes verification to fail closed.

## Replay state in flash with wear limits

- Replay state tracks the last accepted sequence number per issuer.
- State is stored in a small flash region with wear levelling.
- The flash region is split into two slots (A and B). Each write goes to the
  slot with the lower write count.
- A slot header contains: magic, issuer id, sequence number, write count, CRC.
- A slot is valid only when magic and CRC match.
- On boot, the verifier reads both slots and uses the valid one with the
  higher sequence number.
- Writes are limited by the flash endurance. Target: at least 100,000
  accepted commands per slot before wear-out. This must be measured.

## Replay state layout (target)

```text
Offset  Size  Field
0       4     magic (0x54495242)
4       16    issuer_id
20      8     sequence_number (little-endian u64)
28      4     write_count (little-endian u32)
32      2     crc16
34      2     reserved (0x00)
Total: 36 bytes per slot
```text

Two slots: 72 bytes total, plus one flash sector for alignment.

## Behaviour on power loss

- A power loss during a flash write may corrupt the slot being written.
- The other slot remains valid and is used on next boot.
- If both slots are invalid, the verifier fails closed: no command is
  accepted until state is reinitialised by an authorised operator.
- The sequence number is monotonic. A command with a sequence number not
  greater than the stored value is rejected.

## Unsupported in the first version

- Async I/O.
- Dynamic allocation.
- Multi-issuer state beyond the flash slot count.
- Remote key provisioning.

## Notes

- All protocol details remain UNVERIFIED until checked against the standards.
- Target numbers must be measured on real hardware.
