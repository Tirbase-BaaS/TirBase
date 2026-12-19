#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only

// F-08: rejects breaking OpenAPI changes unless info.version is bumped.
//
// The lock records the canonical API surface (paths + methods + operationIds,
// stability markers, and deprecation flags) and the spec version. A change is
// breaking when a *stable* operation is removed or renamed while info.version
// is unchanged. Unstable operations and additive changes are non-breaking.
// Run with --update after an intentional version bump to refresh the lock; CI
// runs the default check mode and fails on a stale or breaking lock.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const specPath = path.join(root, 'docs', 'api', 'gateway-admin-openapi.yaml');
const lockPath = path.join(root, 'docs', 'api', 'openapi-compat.lock.json');

function parseSpec(yaml) {
  const version = /^ {2}version:\s*"([^"]+)"/m.exec(yaml)?.[1] ?? 'unknown';
  const versionHeader =
    /^ {2}x-tirbase-version-header:\s*(.+)$/m.exec(yaml)?.[1]?.trim() ?? null;
  const deprecationPolicy =
    /^ {2}x-tirbase-deprecation-policy:\s*(.+)$/m.exec(yaml)?.[1]?.trim() ?? null;

  const paths = {};
  let currentPath = null;
  let currentMethod = null;
  let currentOp = null;
  let currentStability = 'stable';
  for (const line of yaml.split('\n')) {
    const p = /^ {2}(\/admin\/[A-Za-z0-9_\-/{}]+):\s*$/.exec(line);
    if (p) {
      currentPath = p[1];
      paths[currentPath] ??= { stability: 'stable', methods: {} };
      currentMethod = null;
      currentOp = null;
      currentStability = 'stable';
      continue;
    }
    const xs = /^ {4}x-stability:\s*([A-Za-z0-9_-]+)/.exec(line);
    if (xs && currentPath) {
      currentStability = xs[1];
      paths[currentPath].stability = currentStability;
      continue;
    }
    const m = /^ {4}(get|post|patch|delete|put):\s*$/.exec(line);
    if (m && currentPath) {
      currentMethod = m[1];
      currentOp = { operationId: null, deprecated: false, stability: currentStability };
      paths[currentPath].methods[currentMethod] = currentOp;
      continue;
    }
    const id = /^ {6}operationId:\s*([A-Za-z0-9_]+)/.exec(line);
    if (id && currentPath && currentMethod) {
      paths[currentPath].methods[currentMethod].operationId = id[1];
    }
    const dep = /^ {6}deprecated:\s*(true|false)/.exec(line);
    if (dep && currentPath && currentMethod) {
      paths[currentPath].methods[currentMethod].deprecated = dep[1] === 'true';
    }
    const xsm = /^ {6}x-stability:\s*([A-Za-z0-9_-]+)/.exec(line);
    if (xsm && currentPath && currentMethod) {
      paths[currentPath].methods[currentMethod].stability = xsm[1];
    }
  }
  return { version, versionHeader, deprecationPolicy, paths };
}

const spec = fs.readFileSync(specPath, 'utf8');
const parsed = parseSpec(spec);
const { version, versionHeader, deprecationPolicy, paths } = parsed;

// Canonical surface for hashing: paths -> methods -> {operationId, stability, deprecated}.
const canonicalObj = {};
for (const p of Object.keys(paths).sort()) {
  canonicalObj[p] = {
    stability: paths[p].stability,
    methods: {},
  };
  for (const method of Object.keys(paths[p].methods).sort()) {
    const op = paths[p].methods[method];
    canonicalObj[p].methods[method] = {
      operationId: op.operationId,
      stability: op.stability,
      deprecated: op.deprecated,
    };
  }
}
const canonical = JSON.stringify(canonicalObj);
const hash = crypto.createHash('sha256').update(canonical).digest('hex');

// Contract-element validation (these are required for the versioned console contract).
const contractErrors = [];
if (!versionHeader) contractErrors.push('info.x-tirbase-version-header is missing');
if (!deprecationPolicy) contractErrors.push('info.x-tirbase-deprecation-policy is missing');

const update = process.argv.includes('--update');
const previous = fs.existsSync(lockPath)
  ? JSON.parse(fs.readFileSync(lockPath, 'utf8'))
  : null;

if (contractErrors.length > 0) {
  for (const e of contractErrors) console.error('ERROR: ' + e);
  process.exit(1);
}

if (!previous) {
  if (!update) {
    console.error(`ERROR: ${path.relative(root, lockPath)} is missing; run with --update.`);
    process.exit(1);
  }
} else {
  // Detect removed/changed stable operations.
  const removed = [];
  const previousPaths = previous.paths ?? {};
  for (const [p, prevInfo] of Object.entries(previousPaths)) {
    const prevMethods = prevInfo?.methods ?? prevInfo ?? {};
    for (const [method, prevOp] of Object.entries(prevMethods)) {
      const prevOperationId =
        typeof prevOp === 'string' ? prevOp : prevOp?.operationId;
      const prevStability =
        typeof prevOp === 'string' ? 'stable' : (prevOp?.stability ?? 'stable');
      const currOp = paths[p]?.methods?.[method];
      const currOperationId = currOp?.operationId ?? null;
      if (prevOperationId && prevOperationId !== currOperationId) {
        if (prevStability === 'stable' && previous.version === version) {
          removed.push(`${method.toUpperCase()} ${p} (${prevOperationId})`);
        }
      }
    }
  }

  if (removed.length > 0) {
    console.error('ERROR: breaking OpenAPI change without a version bump.');
    console.error(`  info.version is still ${version}; changed/removed stable operations:`);
    for (const entry of removed) console.error(`    - ${entry}`);
    console.error('Bump info.version and run: node scripts/check-openapi-compat.mjs --update');
    process.exit(1);
  }

  if (previous.hash !== hash) {
    if (previous.version === version) {
      // Non-breaking surface drift (additions or unstable changes): still refresh lock.
      if (!update) {
        console.error(
          `ERROR: OpenAPI surface differs from the committed lock (${previous.version} -> ${version}).`,
        );
        console.error('Run: node scripts/check-openapi-compat.mjs --update');
        process.exit(1);
      }
    } else {
      if (!update) {
        console.error(
          `ERROR: OpenAPI surface differs from the committed lock (${previous.version} -> ${version}).`,
        );
        console.error('Run: node scripts/check-openapi-compat.mjs --update');
        process.exit(1);
      }
    }
  } else {
    console.log(`OK: OpenAPI ${version} matches the compatibility lock.`);
    process.exit(0);
  }
}

if (!update) {
  console.log(`OK: OpenAPI ${version} versioned change; lock refresh required.`);
  process.exit(0);
}

// Build lock paths in the new shape.
const lockPaths = {};
for (const p of Object.keys(paths)) {
  lockPaths[p] = {
    stability: paths[p].stability,
    methods: {},
  };
  for (const method of Object.keys(paths[p].methods)) {
    const op = paths[p].methods[method];
    lockPaths[p].methods[method] = {
      operationId: op.operationId,
      stability: op.stability,
      deprecated: op.deprecated,
    };
  }
}

fs.writeFileSync(
  lockPath,
  JSON.stringify({ version, algorithm: 'sha256', hash, paths: lockPaths }, null, 2) + '\n',
);
console.log(`updated ${path.relative(root, lockPath)} for OpenAPI ${version}`);
