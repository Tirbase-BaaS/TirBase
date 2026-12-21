# Threat model (summary)

The full threat model is `docs/security/THREAT_MODEL.md`. This file summarizes it
for a reviewer. Every section reference points to that document.

## Assets

- Cryptographic key material by role (CommandIssuer, PolicyAuthority, UpdateSigner,
  RevocationManager, Auditor, TimeAnchor, Root CA).
- PrimaryLedger assets: Applied_Effects_Ledger, security event log, monotonic
  counters. Loss is an unrecoverable security event.
- DerivedLedger assets: CRDT delta log (reconstructible).
- Policy and identity: EnvelopeProfile, PolicyBundle, Biscuit tokens, device identity,
  trust root.
- Runtime state: TimeRatchet, AntiReplayWindow, leases, WASM modules, quarantine ledgers.

## Actors

Trusted: CommandIssuer, PolicyAuthority, UpdateSigner, RevocationManager, Auditor,
TimeAnchor, Root Keys (offline, k-of-n).

Adversarial: external attacker, compromised cloud/vendor, compromised mesh peer,
malicious driver, insider with partial key access.

## Trust boundaries

See `docs/security/THREAT_MODEL.md` section 4 (Boundaries 1-7) and
`architecture-overview.md` in this pack.

## Failure modes

Five failure modes are addressed (section 5 of the threat model):

1. Malicious command through a legitimate channel.
2. Bad update or config push.
3. Supplier or central-system outage.
4. Cascading control failure.
5. Comms denial or partition.

## Out-of-scope exclusions

Section 6 of the threat model lists nine non-goals and nine named exclusions,
including no SIL claims, no OS root compromise protection, no physical attack
protection, and no break-glass override.

## Residual risks

Section 7 lists RR-1 through RR-8 with mitigations and owners. Notable:

- 1-of-1 revocation quorum (RR-1).
- Software monotonic counter Level 1 (RR-2); Level 2 needs TPM2/RPMB.
- UNVERIFIED freshness mode (RR-3).
- Noise XX (not Noise IK) (RR-4).
- External dependency security (RR-8).

## Safety disclaimer

TirBase makes no Safety Integrity Level (SIL) claims. It is not a PLC and is not
a replacement for safety-instrumented systems. Certified safety functions must
live in a separately certified layer beneath TirBase.
