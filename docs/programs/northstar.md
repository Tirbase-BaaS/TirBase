# TirBase — Product & Engineering North Star

**Distributed Trust and Execution Infrastructure**

*Internal product, architecture, and engineering doctrine*

---

## 1. Our Mission

TirBase exists to provide distributed trust and execution infrastructure for organizations operating across disconnected, intermittently connected, and independently administered environments.

We enable organizations to maintain trusted, coordinated, and recoverable operations without depending on continuous connectivity or surrendering control of their existing infrastructure.

Our goal is to become foundational infrastructure for distributed physical operations.

TirBase should be usable across industrial, commercial, logistics, energy, defense, and other environments where connectivity, operational continuity, security, and sovereignty matter.

## 2. What We Are Building

TirBase is not another BaaS, database, application framework, or replacement synchronization engine.

**TirBase is a distributed trust and execution infrastructure platform.**

Its responsibilities include:

- Distributed identity and device trust.
- Authentication and authorization of operations.
- Offline-capable policy enforcement.
- Revocation and trust lifecycle management.
- Durable operation recording and execution.
- Recovery and reconciliation.
- Verifiable operational history.
- Coordination across disconnected nodes.
- Integration with existing applications, databases, infrastructure, and physical devices.

The platform should provide these capabilities without requiring organizations to replace the systems they already depend on.

## 3. The Fundamental Product Principle: Integrate, Never Require Replacement

This is one of TirBase's most important architectural and commercial principles.

Organizations have already invested heavily in their technology stacks. They have established databases, authentication systems, synchronization engines, message brokers, APIs, application architectures, operational tooling, and deployment processes.

We must not require customers to discard these investments to adopt TirBase.

**TirBase must integrate into existing infrastructure rather than demand ownership of it.**

A customer should be able to introduce TirBase into one isolated workflow, receive immediate value, and expand adoption incrementally.

### Existing technology remains first-class

TirBase should coexist with:

- PostgreSQL and other databases.
- Supabase and other BaaS platforms.
- Existing authentication and authorization providers.
- Redis and other caching systems.
- Kafka and other message brokers.
- Existing queues and event-driven architectures.
- Existing application synchronization engines.
- Cloud infrastructure and on-premises systems.
- Existing industrial gateways and device ecosystems.
- Applications written in different programming languages.

We should not attempt to replace these systems merely because TirBase could theoretically implement similar functionality.

If a customer's existing system already solves a problem adequately, we should integrate with it.

If TirBase provides a capability that the existing system does not provide, we should make that capability available without requiring a wholesale architectural migration.

### Integration should be incremental

A customer should be able to:

1. Install or deploy a TirBase component.
2. Connect an existing application or infrastructure component.
3. Select a specific workflow that benefits from TirBase.
4. Introduce TirBase's trust and execution guarantees into that workflow.
5. Expand adoption as value is demonstrated.

The first successful integration should not require rewriting an application, changing its database, or migrating its entire data model.

### Do not become another database replacement project

TirBase must not turn into a general-purpose database synchronization product simply because disconnected operation is part of its architecture.

We should not compete unnecessarily with existing databases, BaaS platforms, or synchronization technologies.

Our job is to provide the infrastructure capabilities that make distributed systems more trustworthy and resilient.

---

## 4. European Technological Sovereignty

European technological sovereignty is a strategic positioning and product requirement for TirBase.

European organizations, governments, and critical infrastructure operators increasingly need alternatives that reduce strategic dependencies on technology providers subject to foreign jurisdictions.

This is particularly relevant to:

- Defense and national security.
- Critical infrastructure.
- Energy.
- Industrial operations.
- Telecommunications.
- Transportation and logistics.
- Government systems.
- Sensitive operational data.

TirBase should be developed with the objective of being suitable for European sovereign and security-sensitive deployments.

### Sovereignty must be real

European branding, hosting location, or company registration alone does not establish technological sovereignty.

Our architecture, ownership, operational model, dependencies, and commercial structure must support the sovereignty requirements of the customers we intend to serve.

We should work toward:

- European-controlled deployment options.
- Self-hosted and on-premises operation.
- Offline and disconnected deployment capabilities.
- Customer-controlled data and cryptographic keys.
- Minimal dependency on foreign cloud providers.
- Transparent software supply chains.
- Auditable dependencies and build processes.
- Clear data residency and jurisdictional boundaries.
- Appropriate European hosting and support options.
- Documentation supporting security and procurement assessments.
- The ability to operate without mandatory external control planes.

We should evaluate relevant European regulatory and procurement requirements as part of product development rather than treating compliance as a final-stage exercise.

Our positioning must distinguish between what we technically support, what we have independently verified, and what we are formally certified or authorized to provide.

**Sovereignty is an engineering requirement, not a marketing slogan.**

---

## 5. Architectural Principles

### 5.1 Independent Core

The TirBase core must remain independent of customer-specific technology stacks.

The core should not require Supabase, PostgreSQL, a particular cloud provider, a particular application framework, or a particular programming language.

Rust is an implementation choice, not a restriction on who can use TirBase.

### 5.2 Stable External Interfaces

Customers should integrate with stable, documented interfaces rather than internal implementation details.

We should prioritize:

- Language-neutral APIs.
- Stable protocol contracts.
- Versioned interfaces.
- Rust libraries for native integrations.
- Documented event formats.
- Clear operational and failure semantics.

SDK availability is tracked honestly per language (decision record
`docs/design-notes/sdk-language-coverage.md`, D-2). Statuses: **Available** = shipped
and tested in this repository; **Planned** = committed but not yet shipped;
**Not planned** = not committed, delivered only on demonstrated customer demand.

| Language / surface | Status | Notes |
| --- | --- | --- |
| Rust libraries (core/gateway crates) | Available | Native integration surface; customer stacks stay behind adapters. |
| TypeScript — `@tirbase/sdk` (core WASM wrapper) | Available (unstable surface) | Redesign to stable customer concepts tracked under NS-5. |
| TypeScript — gateway admin client | Available | Generated from `docs/api/gateway-admin-openapi.yaml` (CLAIM-49.1/49.2); admin surface only. |
| Python — gateway admin client | Available | Generated from the same OpenAPI document; standard library only; admin surface only. |
| Go | Planned | Not shipped; requires a language-neutral application HTTP API. Tracked under NS-6. |
| Kotlin | Not planned | Considered only on demonstrated customer demand. |

No SDK may be described as shipped until it exists in the repository with tests in CI
(§4, §8 honesty rule). TypeScript and Go SDKs are not both available today: only
TypeScript is shipped; Go remains planned. Kotlin remains demand-driven.

SDKs should expose stable concepts rather than leaking internal Rust types or requiring customers to understand the internal architecture.

### 5.3 Adapters Over Reimplementations

When integrating with an existing technology, build an adapter wherever practical.

Examples include:

- Supabase integration.
- PostgreSQL integration.
- Kafka integration.
- Existing authentication providers.
- Existing application event systems.
- Industrial communication protocols.
- Device and gateway integrations.

Adapters should translate between TirBase and existing systems.

They should not introduce unnecessary coupling into the core or create separate implementations of TirBase's fundamental guarantees.

### 5.4 Respect Existing Sources of Truth

TirBase must not assume ownership of an organization's entire data model.

Existing databases and applications should remain authoritative for their existing responsibilities.

TirBase should maintain the state, records, and evidence required for its own trust and execution responsibilities.

Where information is exchanged, ownership and consistency rules must be explicit.

### 5.5 Explicit Operational Guarantees

TirBase must clearly distinguish between:

- An operation being received.
- An operation being authenticated.
- An operation being authorized.
- An operation being durably recorded.
- An operation being dispatched.
- An operation being confirmed by a device.
- An operation having an unknown outcome.

We must never represent admission as successful physical execution.

Uncertainty must be represented honestly.

### 5.6 Offline-First, Not Offline-Only

TirBase must work across connected, intermittently connected, and disconnected environments.

Connectivity should improve coordination, not be a prerequisite for every valid local operation.

Offline authorization must have explicit validity, revocation, and risk policies.

Offline authorization is bounded by a configured credential lease (Biscuit token TTL). When trust
information is stale, authorization degrades to the documented operation set, and a device reports
its last-known trust state as possibly stale rather than as proof of non-revocation.

We must not promise instantaneous revocation across a network partition when a disconnected node cannot receive new information.

### 5.7 Security by Construction

Security guarantees must be enforced by the architecture and verified through tests.

Cryptography is not sufficient by itself.

We must validate authorization, execution binding, replay protection, persistence, recovery, identity lifecycle, and failure handling as complete workflows.

---

## 6. Product Architecture

TirBase should evolve around four complementary architectural boundaries.

### A. Core

The independent Rust implementation of trust, identity, policy, execution, recovery, and verification primitives.

It must remain independent of customer databases and application frameworks.

### B. Runtime

A deployable implementation of TirBase that can operate on servers, gateways, and supported edge devices.

It provides the operational environment for local persistence, communications, lifecycle management, and execution.

### C. Integration Ecosystem

SDKs, APIs, connectors, adapters, and protocol implementations that allow existing systems to use TirBase.

Integration must be a first-class product capability, not an afterthought.

### D. Commercial and Enterprise Layer

Proprietary integrations, enterprise management, specialized connectors, deployment tooling, OEM capabilities, support, and other commercial offerings.

Commercial features should extend the platform without unnecessarily fragmenting the core architecture.

---

## 7. Open-Core and Commercial Model

TirBase follows an open-core strategy.

The intended licensing model is:

- **AGPL:** Open-source core.
- **Apache-licensed SDKs:** Accessible integration interfaces for developers and customers.
- **Commercial integrations:** Proprietary connectors and specialized integrations.
- **Enterprise and OEM offerings:** Commercial deployment, management, support, and embedding capabilities.

The open-source core should remain genuinely useful.

Commercial offerings should make TirBase easier to adopt, operate, integrate, manage, and embed at scale.

We should not deliberately cripple the open-source implementation to force commercial adoption.

We must also maintain clear licensing boundaries and obtain appropriate legal review for interactions between AGPL components, Apache SDKs, proprietary integrations, and OEM distributions.

---

## 8. What TirBase Must Not Become

The following are explicit strategic non-goals.

We must not:

- Become another generic BaaS.
- Require customers to replace their databases.
- Reimplement existing customer authentication systems unnecessarily.
- Build a general-purpose replacement for Redis, Kafka, or PostgreSQL.
- Compete with every offline-first synchronization library.
- Force all customer data through TirBase.
- Require a single programming language across customer systems.
- Make cloud connectivity mandatory.
- Build vertical-specific forks of the core.
- Add features without a clear connection to our central infrastructure responsibilities.
- Claim security, certification, hardware compatibility, or regulatory compliance that has not been demonstrated.

TirBase should be horizontal infrastructure with narrow, well-defined integration points.

---

## 9. Product Development Priorities

Our engineering priorities must follow this order:

### Priority 1 — Correctness and security

The existing core and production execution paths must behave as designed.

Fix verified security and execution defects before expanding capabilities.

Every critical guarantee must have regression tests.

### Priority 2 — Reliability and recovery

Validate:

- Network partitions.
- Reconnection.
- Process crashes.
- Power interruption.
- Storage failures.
- Replay and duplicate operations.
- Concurrent operations.
- Recovery after interrupted execution.
- Revocation during disconnection.
- Honest handling of unknown outcomes.

### Priority 3 — Integration experience

Create stable interfaces and demonstrate that TirBase can integrate into existing systems without architectural replacement.

Build small, complete reference integrations rather than numerous incomplete adapters.

### Priority 4 — Physical validation

Use affordable commodity hardware initially.

Validate actual runtime behavior, persistence, device communication, and failure recovery before investing in expensive industrial integrations.

Industrial and defense-specific hardware integrations should increasingly be developed with design partners and OEM customers.

### Priority 5 — Commercial validation

Secure real design partners and deployments.

Prioritize a small number of operational workflows that demonstrate clear value.

Avoid expanding into additional verticals before the platform has proven itself in actual environments.

---

## 10. How We Evaluate Engineering Decisions

Every major feature or architectural change should be evaluated against these questions:

1. Does it strengthen distributed trust, execution, continuity, or verifiability?
2. Does it preserve compatibility with existing customer infrastructure?
3. Can it be integrated without replacing an existing database or application?
4. Does it introduce unnecessary coupling into the core?
5. Does it work in disconnected environments?
6. Are its security and reliability guarantees testable?
7. Does it support European sovereignty and customer control?
8. Can multiple industries use the capability without requiring separate implementations?
9. Does it improve the developer or operator adoption experience?
10. Is it necessary now, or are we expanding scope prematurely?

If a feature requires customers to abandon working infrastructure, we need an exceptionally strong reason.

If an integration can deliver the same value without replacement, that should be our default.

---

## 11. How We Measure Progress

We should measure infrastructure adoption and operational reliability, not simply repository size or feature count.

Important indicators include:

- Number of independent deployments.
- Number of devices and nodes operating under TirBase.
- Successful disconnected operating periods.
- Recovery success after process and power failures.
- Correctly recorded and reconciled operations.
- Independent application and OEM integrations.
- Time required to integrate TirBase into an existing stack.
- Number of production workflows relying on TirBase.
- Paying enterprise and OEM deployments.
- Successful independent security assessments.
- Verified sovereignty and deployment capabilities.

The most meaningful milestone is an external organization relying on TirBase for a real operational requirement without having to replace its existing technology stack.

---

## 12. The Long-Term Vision

TirBase should become a common infrastructure layer for organizations operating distributed systems in environments where connectivity, trust, sovereignty, and operational continuity cannot be assumed.

A company should be able to use TirBase alongside its existing software and hardware, regardless of its database, cloud provider, programming language, or application architecture.

An industrial operator should not need to replace its operational systems.

A drone manufacturer should not need to rewrite its fleet software.

A logistics provider should not need to migrate its database.

A European infrastructure operator should not have to surrender control of critical operational infrastructure to adopt a distributed trust platform.

They should be able to introduce TirBase, connect it to their existing systems, and gain capabilities that were previously difficult or impossible to achieve.

**We are not building another application platform that organizations must migrate to.**

**We are building infrastructure that organizations can build upon.**

---

## Final Principle

> **Integrate, don't replace.**
>
> **Extend existing infrastructure, don't compete with it unnecessarily.**
>
> **Preserve sovereignty, trust, and operational continuity across disconnected environments.**
>
> **Build once as horizontal infrastructure. Enable many industries through integration.**
