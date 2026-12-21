# TirBase

> *Named for Tir — the Armenian god of scribes.*

**Distributed trust and execution infrastructure for organizations operating across disconnected, intermittently connected, and independently administered environments.**

TirBase exists so organizations can authenticate, authorize, durably record, execute, and reconcile critical operations across edge nodes, gateways, and existing systems — without depending on continuous connectivity or surrendering control of their infrastructure.

**Integrate, never replace.** TirBase sits alongside existing databases, authentication providers, message brokers, cloud/on-prem systems, and industrial devices. It does not require customers to migrate off the systems they already depend on.

Read the product and engineering doctrine in [`docs/programs/northstar.md`](docs/programs/northstar.md).

---

## What TirBase is for

TirBase is designed to provide:

- Distributed identity and device trust.
- Authentication and authorization of operations.
- Offline-capable policy enforcement.
- Revocation and trust-lifecycle management.
- Durable operation recording and execution.
- Recovery and reconciliation after interruptions.
- Verifiable operational history.
- Coordination across disconnected nodes.
- Integration with existing applications, databases, infrastructure, and physical devices.

The goal is horizontal infrastructure for distributed physical operations: usable across industrial, commercial, logistics, energy, defense, and other environments where connectivity, operational continuity, security, and sovereignty matter.

## What TirBase is not

- A replacement database, application framework, or synchronization product.
- A platform that requires customers to discard or migrate away from working infrastructure.
- A system that forces all customer data through TirBase.
- A single-language platform or a single application architecture.
- A cloud-dependent service with a mandatory external control plane.
- A set of vertical-specific forks of the core.
- A source of security, certification, hardware-compatibility, or regulatory-compliance claims that have not been demonstrated.

## Principles

- **Integrate, never replace.** Existing databases, auth providers, brokers, applications, and devices remain first-class. Adoption should start with one workflow and expand incrementally.
- **Independent core, adapters over reimplementations.** Customer-specific stacks belong behind adapters, not inside `tirbase-core` or `tirbase-guard`.
- **Explicit operational guarantees.** Receipt, authentication, authorization, durable recording, dispatch, device confirmation, and unknown outcomes are separate states. Admission is never presented as successful physical execution.
- **Offline-first, not offline-only.** Connectivity improves coordination; it is not a prerequisite for every valid local operation. Offline authorization has explicit validity, revocation, and risk policies.
- **Security by construction.** Authorization, execution binding, replay protection, persistence, recovery, identity lifecycle, and failure handling are validated as complete workflows, not cryptography in isolation.
- **European technological sovereignty.** The architecture supports self-hosted and on-premises operation, customer-controlled keys, disconnected deployments, auditable supply chains, and minimal dependence on external cloud providers.
- **Horizontal infrastructure.** One platform serves many industries through narrow integration points rather than vertical forks.

---

## Architecture

TirBase is organized around four complementary boundaries:

| Boundary | Responsibility | Repository footprint |
| --- | --- | --- |
| **A. Core** | Independent trust, identity, policy, execution, recovery, and verification primitives | `tirbase-core`, `tirbase-guard`, `tirbase-types` |
| **B. Runtime** | Deployable edge/server runtime, local persistence, communications, device boundary, and operator tooling | `tirbase-gateway`, `tirbase-admin`, `tirbase-drivers` |
| **C. Integration ecosystem** | Stable SDKs, APIs, connectors, protocol adapters, and reference packs | `tirbase-sdk`, `sdk/`, `tirbase-driver-api`, `tirbase-integrations`, `tirbase-notify`, `tirbase-epcis`, `tirbase-en16931`, `tirbase-demo` |
| **D. Commercial and enterprise layer** | Proprietary connectors, specialized integrations, enterprise management, OEM capabilities, and support | Private sibling repositories; the open-core boundary is enforced by `scripts/check-commercial-boundary.py` |

The current workspace still contains vertical domain crates scheduled for relocation outside the AGPL core; that work is tracked as NS-1 and NS-2 in [`docs/programs/northstar-program.md`](docs/programs/northstar-program.md).

### Command execution model

```mermaid
flowchart LR
    CMD["Command received"] --> AUTHN["Authenticate"]
    AUTHN --> AUTHZ["Authorize + admit"]
    AUTHZ --> DUR["Durably record"]
    DUR --> DISP["Dispatch to guard-owned driver"]
    DISP --> CONF["Device confirmation"]
    CONF --> DONE["Complete / Failed"]
    DISP -. "timeout or missing confirmation" .-> UNKNOWN["Unknown — never reported as confirmed actuation"]
```text

Every command converges on guarded admission before dispatch. **[Status: Implemented and wired]** The pipeline keeps receipt, authentication, authorization, durable recording, dispatch, and device confirmation distinct, and represents an unconfirmed physical outcome as `Unknown` rather than success. **[Status: Implemented and wired]**

---

## What is implemented today

Status labels follow [`CLAIMS.md`](CLAIMS.md):

- **[Status: Implemented and wired]** — coded, reachable from production code, and backed by a test or CI gate.
- **[Status: Implemented but not wired]** — coded and tested, but not yet reachable from a production caller. Not done.
- **[Status: Planned]** — not yet implemented.

Some implemented-and-wired claims still require hardware or external evidence before they are considered proven; those are listed in the verification summary below and in [`CLAIMS.md`](CLAIMS.md).

| Area | Status | What exists today |
| --- | --- | --- |
| Command guard and execution pipeline | **[Status: Implemented and wired]** | Ingress paths converge on guarded admission before dispatch; durable effects ledger, explicit `Complete` / `Failed` / `Unknown` outcomes, monotonic time ratchet, freshness policy, and catalogued security events. Execution-binding and ingress remediation is tracked in NS-9 and NS-10. |
| Identity, authorization, and trust lifecycle | **[Status: Implemented and wired]** | Ed25519 DID identities, Biscuit capability tokens, trust-root/key lifecycle, M-of-N revocation accumulation, Causal Contamination Engine, signed schema-migration gate, and non-destructive side-car recovery. Manager-roster and offline-policy hardening is tracked in NS-10. |
| Mesh coordination and local state | **[Status: Implemented and wired]** | `rust-libp2p` gossipsub mesh with Noise_IK sessions, mDNS discovery, fragmentation down to 256-byte MTU, bounded multi-hop relay, local SQLite persistence, and CRDT merge paths. |
| BLE routing bridge | **[Status: Implemented but not wired]** | Chunk framing, assembly, and dispatch are implemented and pass emulated-link tests; the real-radio path is not wired into a production caller. |
| LoRa and satellite transports | **[Status: Planned]** | Named in design documents; no driver implementation or integration test exists. |
| Durability, scheduling, and recovery | **[Status: Implemented and wired]** | Two-tier durability with signed receipt quorum, deficit round-robin scheduling, per-table compaction policy, Saturate Mode, and restart/power-loss recovery procedures. Spatial-diversity hardening is tracked in NS-11. |
| Runtime and operator surface | **[Status: Implemented and wired]** | Gateway health endpoint, admin Unix socket with peer-credential checks, operator authentication/authorization, time ratchet, security event log, simulator, and HIL procedures/evidence harnesses. Physical lab execution remains hardware-gated. |
| TypeScript SDK | **[Status: Implemented and wired]** | `@tirbase/sdk` wraps the WASM core for local operations, trust state, manager operations, and events; generated admin clients cover the gateway admin API. Public-surface cleanup is tracked in NS-5. |
| Integration framework | **[Status: Implemented but not wired]** | Generic connector primitives (HTTP, webhook, MQTT, CSV, SFTP, mapping, retries, idempotency, dead-letter, auth) exist as Apache-2.0 crates; runtime ownership and production wiring are tracked in NS-3, NS-4, and NS-8. |
| Go and Kotlin SDKs | **[Status: Planned]** | Language coverage and interface design are tracked in NS-6. |
| Anchor-attested location | **[Status: Planned]** | Hardware-attested location for geographic quorum guarantees is a design-level feature, not implemented. |

---

## Known limitations and open work

The consolidated execution backlog is [`docs/programs/northstar-program.md`](docs/programs/northstar-program.md). Its release gates take precedence over feature expansion:

- **Physical execution (NS-9):** wire all ingress paths to the supervised driver, bind hardware frames to the authorized permit, propagate mesh authorization tokens, and make admission/durability/dispatch/device-confirmation response fields explicit.
- **Trust and authorization (NS-10):** remove caller-controlled security time from local-admin ingress, authenticate local clients by peer credentials, enforce a versioned revocation-manager roster, and define/enforce offline authorization and revocation policy.
- **Distributed correctness (NS-11):** make the cloud outbox durable, anchor audit checkpoints externally, fail closed on contamination-tag write errors, reject DAG cycles, and make quorum degradation explicit.

Additional honest limitations:

- Revocation is **not instantaneous across a network partition**: an isolated device retains a valid Biscuit token until its lease or TTL expires. Offline authorization must have explicit bounds and failure behavior.
- Spatial diversity can degrade to flat K-of-N without hardware-attested location; geographic guarantees require trusted attestations.
- Physical hardware-in-the-loop validation on the reference hardware, external cryptographic review, and penetration testing are not complete. Their scope and status are tracked in [`docs/security/security-findings.md`](docs/security/security-findings.md) and [`CLAIMS.md`](CLAIMS.md).
- LoRa and satellite transports, real-radio BLE integration, production adapters for existing stacks (starting with OIDC/integration examples), and Go/Kotlin SDKs are not yet delivered.

---

## Documentation and development

Start with the documentation map: [`docs/README.md`](docs/README.md).

| Resource | Purpose |
| --- | --- |
| [`docs/programs/northstar.md`](docs/programs/northstar.md) | Product, architecture, and engineering doctrine |
| [`docs/programs/northstar-program.md`](docs/programs/northstar-program.md) | Consolidated code-alignment backlog, decisions, release gates, and sequencing |
| [`docs/architecture/`](docs/architecture/) | Effect semantics, invariants, state inventory, token schema, freshness policy, traceability, and related design references |
| [`docs/security/`](docs/security/) | Threat model, security programme, adversary scenarios, event catalog, findings, and scopes |
| [`docs/guides/`](docs/guides/) | Operator, integrator, auditor, and partner guides |
| [`CLAIMS.md`](CLAIMS.md) | Full machine-readable verification registry with production caller and test/CI gate per claim |
| [`AGENTS.md`](AGENTS.md) | Contributor and agent rules, North Star checklist, and required gates |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution process and DCO sign-off |
| [`SECURITY.md`](SECURITY.md) | Coordinated vulnerability disclosure |
| [`LICENSING.md`](LICENSING.md) | Authoritative component licence matrix and open-core boundary |

Run the core repository gates before opening a pull request:

```sh
bash scripts/check-claims.sh CLAIMS.md
bash scripts/check-docs-claims.sh
bash scripts/check-northstar.sh
python3 scripts/check-commercial-boundary.py
```text

---

## License

TirBase uses a split open-core licence:

- **Runtime and server** — `tirbase-core`, `tirbase-guard`, `tirbase-gateway`,
  `tirbase-drivers`, `tirbase-admin`, `tirbase-sim`, and the WASM core are licensed
  under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).
- **Integration surface** — `tirbase-types`, `tirbase-driver-api`, `tirbase-integrations`,
  `tirbase-notify`, `tirbase-epcis`, `tirbase-en16931`, SDKs, and reference demo packs
  are licensed under the [Apache License 2.0](LICENSE-APACHE).
- **Commercial licensing** — OEM embedding, certified builds, support, and proprietary
  connectors/kits are available separately; proprietary deliverables live in private
  sibling repositories.

There is no MIT-licensed first-party code in this repository. See [`LICENSING.md`](LICENSING.md)
for the authoritative component matrix, SDK packaging details, and contribution terms.

---

<!-- README-STATUS:BEGIN -->
## Verification status

*Generated from `CLAIMS.md` by `scripts/generate-readme-status.py` (CLAIM-50.2). Do not edit this section manually.*

- **Proven:** 446
- **Implemented and wired (unproven):** 3
- **Implemented but not wired:** 17
- **Planned:** 7
- **Total claims:** 473

**Implemented and wired, awaiting evidence:** `CLAIM-6.7b`, `CLAIM-52.2`, `CLAIM-52.3`.

**Not done (no production caller yet):** `CLAIM-34.9`, `CLAIM-34.10`, `CLAIM-34.11`, `CLAIM-34.13`, `CLAIM-34.14`, `CLAIM-34.16`, `CLAIM-34.17`, `CLAIM-34.19`, `CLAIM-34.20`, `CLAIM-34.22`, `CLAIM-34.23`, `CLAIM-34.25`, `CLAIM-34.26`, `CLAIM-34.28`, `CLAIM-34.29`, `CLAIM-65.2`, `CLAIM-67.4`.

**Planned (not yet implemented):** `CLAIM-4.2`, `CLAIM-30.7`, `CLAIM-30.10`, `CLAIM-32.4`, `CLAIM-52.1`, `CLAIM-64.1`, `CLAIM-67.5`.

The full claim registry, including each claim's production caller and test or CI gate, is maintained in [`CLAIMS.md`](CLAIMS.md). Product direction and open engineering work are tracked in [`docs/programs/northstar.md`](docs/programs/northstar.md) and [`docs/programs/northstar-program.md`](docs/programs/northstar-program.md).

<!-- README-STATUS:END -->

*TirBase — data that survives the field.*
