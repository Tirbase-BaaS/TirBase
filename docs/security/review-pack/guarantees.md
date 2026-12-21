# Guarantees from CLAIMS.md

`CLAIMS.md` is the machine-readable registry of every security and correctness
claim. Each row maps a `CLAIM-*` id to claim text, status, production caller, and
test or CI gate. This pack summarizes the registry; the full table is in
`CLAIMS.md`.

## Status vocabulary

- `Proven` — backed by a passing test or CI gate, and the production caller is recorded.
- `Implemented but not wired` — code and test exist, but no production call site reaches it.
- `Planned` — committed to, but backing test not yet written.

## Counts (as of README status block)

| Status | Count |
| --- | ---: |
| Proven | 430 |
| Implemented and wired (unproven) | 3 |
| Implemented but not wired | 1 |
| Planned | 6 |
| Total | 440 |

## Not done or planned (from README)

Implemented and wired, awaiting evidence:

- CLAIM-6.7b, CLAIM-52.2, CLAIM-52.3.

Not done (no production caller yet):

- CLAIM-34.9 (BLE native radio adapter, `BtleplugCentral`).

Planned (not yet implemented):

- CLAIM-4.2, CLAIM-30.7, CLAIM-30.10, CLAIM-32.4, CLAIM-52.1, CLAIM-64.1.

## How to verify a claim

1. Open `CLAIMS.md` and find the claim id.
2. Read the `Production Caller` column (path that must be reachable from a crate root).
3. Read the `Test or CI Gate` column (test function name or CI job).
4. Run the cited test or gate (see `build-and-test.md`).
5. `scripts/check-claims.sh CLAIMS.md` fails CI if a Proven row has an empty gate
   or caller, or if a production-caller path is not reachable.

## Claim gates

- `bash scripts/check-claims.sh CLAIMS.md`
- `bash scripts/check-docs-claims.sh`
- `python3 scripts/generate-readme-status.py` (regenerates README status block)
