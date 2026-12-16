// SPDX-License-Identifier: Apache-2.0

/**
 * @tirbase/sdk — public package entry point.
 *
 * Re-exports the `TirBase` class and a curated set of stable, customer-facing
 * types. Internal bridge types and Rust-mirroring mechanism types
 * (contamination, taint, affected-row, incident, saturate-signature, raw
 * revocation internals) are intentionally NOT exported here; they remain
 * implementation details behind the adapter layer (NS-5).
 * See `docs/design-notes/ts-sdk-public-surface.md`.
 *
 *   import { TirBase, TrustLevel, WriteResult } from '@tirbase/sdk';
 */

// ─── Main class ───────────────────────────────────────────────────────────────
export { TirBase } from './tirbase';

// ─── Types ────────────────────────────────────────────────────────────────────
export type {
  // Core operational types
  TrustLevel,
  DurabilityTier,
  ConnectionStatus,
  MeshStatus,
  UnverifiedWarning,
  WriteResult,
  QueryResult,

  // Contamination / incident types (stable names)
  ContaminationSource,
  AffectedRecord,
  AuditEntry,
  ContaminationIncident,

  // Event payload types
  DurabilityTierChangedEvent,
  TrustLevelChangedEvent,

  // Manager / revocation types
  RevocationStatus,

  // Config types
  InitConfig,
  DeploymentConfig,

  // Event map (for typed event listener registration)
  TirBaseEvents,
} from './types';

// ─── Error classes (need value export, not just type) ─────────────────────────
export { TirBaseInitError, TirBaseNotInitializedError } from './types';
