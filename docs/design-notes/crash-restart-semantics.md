# Crash and restart semantics (P026)

## Guarantees

1. **Nothing is replayed.** A command that was admitted and committed to the
   applied-effects ledger (Stage 16 `Actuating` row) is never re-dispatched
   after a crash or restart. The idempotency record plus the `Actuating` row
   make the retried command return the cached original result with
   `idempotency_cache_hit = true` and no wire traffic.

2. **Pending actions become `Unknown`, not `Complete`.** If the process dies
   between dispatch (encoding the actuation frame) and the terminal
   acknowledgement, the row stays `Actuating`. On boot, `reconcile_on_boot`
   reads back the device state; a timeout or mismatch leaves the entry as
   `Unknown` (never `Complete`). `Complete` is recorded only when the device
   confirms success.

3. **Manual override is not blocked.** The guard never holds a lock that
   prevents an operator from issuing a manual override or the device's own
   failsafes from acting. A crashed guard simply stops enforcing; the device's
   local safety logic and any manual override remain available.

4. **No duplicate actuation.** Even across a crash at every durable write
   boundary, each idempotency key actuates at most once. This is exercised by
   scenario S13 (`tirbase-sim/src/scenarios/s13_crash_every_step.rs`) and the
   MAVLink dispatch path uses the same Stage 16–19 commit boundary.

## Crash boundaries tested

S13 injects an `Actuating` row for each step 0..4, runs `reconcile_on_boot`,
and asserts every row reaches a terminal state with at least one `Unknown`.
A retry after the crash returns the cached result with no second dispatch.
A crash between encoding and acknowledgement leaves the row `Unknown` (not
`Complete`) after reconciliation.
