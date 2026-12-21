# LoRa-class transport design note (P048)

**Status:** Design note only. No driver, radio adapter, or integration test exists.
LoRa and satellite transports remain **Planned** (see `README.md` status table).
This note does not claim support, certification, or hardware validation.

## 1. Purpose

This note defines how a LoRa-class (or other very-low-bandwidth, duty-cycled)
radio link would carry TirBase traffic. It reuses the fragmentation code that
already exists in `tirbase-core/src/transport/fragment.rs` and the
`mesh_mtu` configuration in `DeploymentConfig`. It does not add code.

## 2. Transport properties (UNVERIFIED / EXAMPLE)

LoRa-class links differ from the mesh transports TirBase targets today
(Wi-Fi / Ethernet / BLE) in four ways. The numeric values below are
**illustrative examples only**; confirm every one against the chosen radio,
region, and regulatory band before use.

| Property | Typical LoRa-class value (EXAMPLE) | Notes |
| --- | --- | --- |
| Airtime per frame | tens to hundreds of ms | Depends on spreading factor, bandwidth, coding rate, payload size |
| Duty cycle | 0.1 % – 10 % per sub-band (region-dependent) | Regulatory limit; not a TirBase setting |
| Maximum payload per frame | 256 bytes (application) | Matches the BLE/LoRa-class MTU already used by tests |
| Availability | Intermittent, lossy, high latency | No continuous channel assumed |

Regulatory duty-cycle limits are the reason `LORA_DUTY_CYCLE` is emitted as a
startup diagnostic (`tirbase-core/src/diagnostics/mod.rs`). TirBase does not
assume continuous channel availability on these transports.

**Open question for a design partner:** which exact band, spreading factor,
and regional duty-cycle table this deployment must obey, and who owns
compliance evidence.

## 3. 256-byte message budget

The transport's unit of work is one frame of at most 256 bytes of
application payload. This is the value already exercised by the real-mesh
tests (`mesh_mtu = 256`, `fragmented_large_row_crosses_a_256_byte_mesh_mtu`)
and documented on `DeploymentConfig::mesh_mtu`.

Rules:

1. No single transmitted frame may exceed 256 bytes of application payload.
2. A larger message is split into `DeltaFragment`s of at most 256 bytes
   using the existing `fragment()` function.
3. Reassembly uses the existing `ReassemblyBuffer` with its stale-timeout
   (`FRAGMENT_STALE_TIMEOUT_US = 30 s`) and slot caps.
4. A fragment that does not arrive within the stale window is dropped; the
   sender must retransmit the whole message if needed. Partial reassembly
   never completes.

The wire format on the link is out of scope here; whatever framing the radio
driver uses, the TirBase payload handed to it must respect the 256-byte cap.

## 4. Fragmentation (reuse existing code)

Do **not** write new fragmentation logic. Reuse:

- `tirbase-core/src/transport/fragment.rs` — `fragment()`, `reassemble()`,
  `DeltaFragment`, `ReassemblyBuffer`.
- `DeploymentConfig::mesh_mtu` (set to `256` for this class).
- `MeshTransport.config.mtu` fed from `mesh_mtu` in `CoreHandle::init`.
- `GossipMessage::InboundDeltaFragment` for carrying fragments over the mesh.

The only new work for a LoRa adapter is the radio driver that moves already-
fragmented bytes onto the air and back. Reassembly, dedup of completed
Deltas, and stale-slot eviction are already implemented and tested.

## 5. What must never be sent over a LoRa-class link

The following must not be carried on this transport, even fragmented, because
the airtime, duty cycle, or loss rate makes them unsafe or impractical:

1. **Firmware or software updates / manifests** — too large; use a
   broadband link or out-of-band delivery.
2. **Migration Deltas** (`InboundMigrationDelta`, `InboundMigrationRevocationDelta`)
   — schema migration payloads are large and not time-critical; require
   a connected, high-bandwidth path.
3. **Security-event batches** (`SecurityEventSync`) — high volume; would
   exhaust the duty cycle.
4. **Checkpoint hashes / tail-anchoring traffic** (`CheckpointHash`) when
   frequent — only the minimal anchor, and only when connectivity allows.
5. **Revocation Deltas** in bulk — a single revocation is small, but bulk
   sync of many revocations is not; reconcile on a broadband link first.
6. **Large CRDT Deltas** whose `automerge_bytes` exceed a few fragments —
   prefer summarised state or wait for a better link.
7. **Anything requiring a low-latency acknowledgement** — LoRa round-trips
   are seconds; commands with tight expiry must not depend on this link.
8. **Unencrypted or unsigned payloads** — the link is untrusted; every
   frame must be authenticated and encrypted by the existing Noise session
   layer, or the message must not be sent.

Small, signed, single-target commands and short telemetry are the intended
traffic. Everything else waits for a better link or a store-and-forward
queue.

## 6. Byte budget for a signed command

Measured against the current JSON encoding used by `GossipMessage::to_bytes()`
(`serde_json`), a `CommandMessage` (CLAIM-11.1, PV-4.1/4.2) serialises as
follows. These are real measurements from `tirbase-types`, not estimates.

| Command shape | Size (bytes) | Fragments at 256 B |
| --- | ---: | ---: |
| Minimal signed command (no auth token, no challenge nonce, no co-signature) | 526 | 3 |
| + challenge nonce (32 bytes) | 587 | 3 |
| + one co-signature | 742 | 3 |
| + 200-byte authorization token (Biscuit) | 925 | 4 |
| Max-ish: nonce + 200-byte token + one co-signature | 1202 | 5 |

A minimal signed command is **526 bytes**, so it needs **3 fragments** on a
256-byte link. Adding the authorization token (Biscuit) is the main growth
driver; a deployment that must send commands over LoRa should keep tokens
short or deliver them out of band.

If a compact encoding (for example CBOR) replaces JSON on this link, re-measure
with the same shapes before adopting the numbers above.

## 7. Duty-cycle and airtime planning (UNVERIFIED)

Because the duty cycle is a regulatory property, TirBase cannot set it. A
deployment using this design must:

1. Record the regional duty-cycle limit in its deployment config and
   operations runbook (UNVERIFIED until measured).
2. Size the command and telemetry rate so that total airtime stays below the
   limit with headroom; include retransmissions and fragments in the count.
3. Treat the link as unavailable when the duty-cycle budget is exhausted;
   queue, do not drop silently, and surface the `LORA_DUTY_CYCLE` diagnostic.
4. Prefer store-and-forward over real-time delivery for anything that is not
   safety-critical and time-bound.

## 8. Claim status

- No claim is added or changed by this note.
- LoRa and satellite transports remain **Planned** in `CLAIMS.md` / `README.md`.
- No hardware, radio, or field evidence exists. Any future claim must be
  backed by named evidence and pass `scripts/check-claims.sh`.

## 9. Follow-up (out of scope for this note)

1. Select a radio driver and region; verify airtime and duty-cycle numbers.
2. Wire a LoRa adapter behind the existing fragmentation path
   (`mesh_mtu = 256`) and test reassembly over a real link.
3. Decide whether commands over LoRa need a shorter Biscuit token profile.
4. Add HIL or field evidence before any claim status change.
