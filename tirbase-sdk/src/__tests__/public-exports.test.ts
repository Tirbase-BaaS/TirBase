// SPDX-License-Identifier: Apache-2.0

import * as fs from 'fs';
import * as path from 'path';

describe('public SDK export surface (NS-5a)', () => {
  const indexPath = path.resolve(__dirname, '..', 'index.ts');
  const indexSource = fs.readFileSync(indexPath, 'utf8');

  test('runtime value exports are exactly the public classes', () => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const mod = require('../index');
    const keys = Object.keys(mod).sort();
    expect(keys).toEqual([
      'TirBase',
      'TirBaseInitError',
      'TirBaseNotInitializedError',
    ]);
  });

  test('public index does not export internal bridge or mechanism types', () => {
    const forbidden = [
      'WasmCore',
      'MockWasmCore',
      'TaintSource',
      'AffectedRow',
      'IncidentContextObject',
      'SaturateManagerSignature',
    ];
    for (const name of forbidden) {
      // Match as a whole identifier token, allowing export/type qualifiers.
      const re = new RegExp(`\\b${name}\\b`);
      expect(re.test(indexSource)).toBe(false);
    }
  });

  test('public index exports the stable customer-facing types', () => {
    const required = [
      'TrustLevel',
      'DurabilityTier',
      'ConnectionStatus',
      'MeshStatus',
      'UnverifiedWarning',
      'WriteResult',
      'QueryResult',
      'ContaminationSource',
      'AffectedRecord',
      'AuditEntry',
      'ContaminationIncident',
      'DurabilityTierChangedEvent',
      'TrustLevelChangedEvent',
      'RevocationStatus',
      'InitConfig',
      'DeploymentConfig',
      'TirBaseEvents',
    ];
    for (const name of required) {
      expect(indexSource).toContain(name);
    }
  });
});
