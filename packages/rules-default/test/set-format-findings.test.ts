// packages/rules-default/test/set-format-findings.test.ts
//
// Findings-level check for set-format configurations (JunOS, VyOS, PAN-OS):
// a configuration in brace format and its `set` command equivalent must
// produce the same rule findings, and set-format input must never silently
// produce zero findings.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, RuleEngine, detectVendor, getVendor } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { getRulesByVendor } from '../src';
import {
  JUNIPER_JUNOS_FIXTURE_PAIRS,
  VYOS_FIXTURE_PAIRS,
  PALOALTO_PANOS_FIXTURE_PAIRS,
} from '../../core/test/helpers/fixture-pairs';

const CORE = join(__dirname, '../../core');

function scan(text: string, vendorId: string): RuleResult[] {
  const vendor = getVendor(vendorId);
  const ast = new SchemaAwareParser({ vendor }).parse(text);
  return new RuleEngine().run(ast, getRulesByVendor(vendorId));
}

/** Findings without locations (line numbers legitimately differ between formats). */
function summarize(results: RuleResult[]): string[] {
  return results
    .map((r) => `${r.ruleId} ${r.passed ? 'PASS' : 'FAIL'} ${r.level} [${r.nodeId}] ${r.message}`)
    .sort();
}

describe('Set-format findings equal brace-format findings', () => {
  const pairs = [
    ...JUNIPER_JUNOS_FIXTURE_PAIRS,
    ...VYOS_FIXTURE_PAIRS,
    ...PALOALTO_PANOS_FIXTURE_PAIRS,
  ];

  for (const pair of pairs) {
    test(`${pair.name}: same findings for brace and set format`, () => {
      const braceText = readFileSync(join(CORE, pair.indentedPath), 'utf-8');
      const setText = readFileSync(join(CORE, pair.flatPath), 'utf-8');

      // Auto-detection must pick the same vendor for both formats
      expect(detectVendor(braceText).id).toBe(pair.vendor);
      expect(detectVendor(setText).id).toBe(pair.vendor);

      const braceFindings = scan(braceText, pair.vendor);
      const setFindings = scan(setText, pair.vendor);

      expect(setFindings.length).toBe(braceFindings.length);
      expect(summarize(setFindings)).toEqual(summarize(braceFindings));
    });
  }
});

describe('Set-format input is evaluated by vendor rules', () => {
  test('JunOS: missing root-authentication and filter without deny term are reported', () => {
    const config = [
      'set version 21.4R3',
      'set system host-name edge-01',
      'set system services ssh',
      'set firewall family inet filter PROTECT-RE term ALLOW-SSH from protocol tcp',
      'set firewall family inet filter PROTECT-RE term ALLOW-SSH then accept',
    ].join('\n');

    const failures = scan(config, 'juniper-junos').filter((r) => !r.passed);
    const ids = failures.map((r) => r.ruleId);
    expect(ids).toContain('JUN-SYS-001');
    expect(ids).toContain('JUN-FW-001');

    // Findings point at real lines of the set-format input
    const rootAuth = failures.find((r) => r.ruleId === 'JUN-SYS-001');
    expect(rootAuth?.loc?.startLine).toBe(1);
    const filter = failures.find((r) => r.ruleId === 'JUN-FW-001');
    expect(filter?.message).toContain('filter PROTECT-RE');
    expect(filter?.loc?.startLine).toBe(3);
  });

  test('VyOS: firewall rules from set commands are evaluated', () => {
    const config = [
      "set firewall name WAN_IN default-action 'accept'",
      "set firewall name WAN_IN rule 10 action 'accept'",
      "set interfaces ethernet eth0 address '192.0.2.1/24'",
      "set system host-name 'vyos-edge'",
    ].join('\n');

    const vendorFindings = scan(config, 'vyos').filter((r) => r.ruleId.startsWith('VYOS-'));
    expect(vendorFindings.length).toBeGreaterThan(0);
    // Nothing was left as an unstructured top-level command
    const ast = new SchemaAwareParser({ vendor: getVendor('vyos') }).parse(config);
    expect(ast.every((n) => n.type === 'section')).toBe(true);
  });

  test('PAN-OS: security rules from set commands are evaluated', () => {
    const config = [
      'set rulebase security rules any-any from any',
      'set rulebase security rules any-any to any',
      'set rulebase security rules any-any source any',
      'set rulebase security rules any-any destination any',
      'set rulebase security rules any-any application any',
      'set rulebase security rules any-any service any',
      'set rulebase security rules any-any action allow',
    ].join('\n');

    const failures = scan(config, 'paloalto-panos').filter(
      (r) => !r.passed && r.ruleId.startsWith('PAN-')
    );
    expect(failures.length).toBeGreaterThan(0);
  });
});

describe('Set-format findings sit on their own lines', () => {
  test('JUN-ZONE-004: brace and set twins give the same findings, each at its "all" line', () => {
    const brace = [
      'security {',
      '    zones {',
      '        security-zone untrust {',
      '            interfaces {',
      '                ge-0/0/0.0 {',
      '                    host-inbound-traffic {',
      '                        system-services {',
      '                            all;',
      '                        }',
      '                        protocols {',
      '                            all;',
      '                        }',
      '                    }',
      '                }',
      '            }',
      '        }',
      '        security-zone trust {',
      '            host-inbound-traffic {',
      '                system-services {',
      '                    all;',
      '                }',
      '            }',
      '        }',
      '    }',
      '}',
    ].join('\n');
    const set = [
      'set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services all',
      'set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic protocols all',
      'set security zones security-zone trust host-inbound-traffic system-services all',
    ].join('\n');
    const findings = (text: string) =>
      scan(text, 'juniper-junos')
        .filter((r) => r.ruleId === 'JUN-ZONE-004' && !r.passed)
        .map((r) => ({ nodeId: r.nodeId, message: r.message, line: r.loc?.startLine }));

    const braceFindings = findings(brace);
    const setFindings = findings(set);
    expect(braceFindings.map((f) => f.line)).toEqual([7, 10, 19]);
    expect(setFindings.map((f) => f.line)).toEqual([0, 1, 2]);
    expect(setFindings.map(({ nodeId, message }) => ({ nodeId, message }))).toEqual(
      braceFindings.map(({ nodeId, message }) => ({ nodeId, message }))
    );
    expect(braceFindings).toHaveLength(3);
  });
});
