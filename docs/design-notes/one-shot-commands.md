# Design Note — Declarative State vs One-Shot Commands (P019)

## Context

Declarative state (limits, mission, parameters, firmware version) is checked
against the `EnvelopeProfile` and versioned. One-shot actions (arm, takeoff,
land, return-to-launch, mode change) carry an expiry and are single use.

## Decision

- Declarative state commands follow the normal envelope checks and policy
  versioning. They may be re-issued; the guard deduplicates by idempotency key.
- One-shot actions carry an expiry in **monotonic** time (`now_est` / monotonic
  clock), never wall clock. They are consumed exactly once via `OneShotRegistry`.
- Safety actions (`return_to_launch`, `land`) must never be blocked by a
  missing quorum. The Stage 15 quorum check in `admit.rs` skips these params
  even when the profile marks them critical. This exception is documented here
  and tested in `tirbase-guard` tests.

## Monotonic time

Expiry uses `monotonic_now` (CLOCK_BOOTTIME) through `TimeSource`, matching
the authenticated-time model in `time.rs`. Wall-clock changes cannot extend
validity.

## Safety exception

Return-to-launch and land are safety actions. A missing quorum (no
co-signatures, no pending-approval provider) does not block them. This is
explicit and tested.
EOF
echo done
