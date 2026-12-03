// packages/rules-default/test/suppressions-set-format.test.ts
//
// Inline suppressions in set-format configurations (gecko#41 + gecko#29):
// directives refer to ORIGINAL line numbers of the set-format input, which is
// where set-format findings are reported.

import { describe, test, expect } from 'bun:test';
import {
  SchemaAwareParser,
  RuleEngine,
  getVendor,
  parseInlineDirectives,
  applySuppressions,
} from '@sentriflow/core';
import { readFileSync } from 'fs';
import { join } from 'path';
import { getRulesByVendor } from '../src';

const FIXTURES = join(__dirname, '../../core/test/fixtures');

function scanWithSuppressions(text: string, vendorId: string) {
  const vendor = getVendor(vendorId);
  const ast = new SchemaAwareParser({ vendor }).parse(text);
  const results = new RuleEngine().run(ast, getRulesByVendor(vendorId));
  return applySuppressions(results, { inline: parseInlineDirectives(text, vendor) });
}

describe('Inline suppressions in set-format configurations', () => {
  const base = [
    'set version 21.4R3',
    'set system host-name edge-01',
    'set system services ssh',
    'set firewall family inet filter PROTECT-RE term ALLOW-SSH from protocol tcp',
    'set firewall family inet filter PROTECT-RE term ALLOW-SSH then accept',
  ];

  test('JunOS: disable-next-line before a set line suppresses the finding on it', () => {
    const unsuppressed = scanWithSuppressions(base.join('\n'), 'juniper-junos');
    const finding = unsuppressed.kept.find((r) => r.ruleId === 'JUN-FW-001' && !r.passed);
    expect(finding?.loc?.startLine).toBe(3);

    const text = [
      ...base.slice(0, 3),
      '# sentriflow-disable-next-line JUN-FW-001 -- lab router, filter applied upstream',
      ...base.slice(3),
    ].join('\n');
    const { kept, suppressed } = scanWithSuppressions(text, 'juniper-junos');

    expect(kept.some((r) => r.ruleId === 'JUN-FW-001' && !r.passed)).toBe(false);
    expect(suppressed).toHaveLength(1);
    expect(suppressed[0]?.result.ruleId).toBe('JUN-FW-001');
    // Reported on the original (1-based line 5) set line after the comment.
    expect(suppressed[0]?.result.loc?.startLine).toBe(4);
    expect(suppressed[0]?.suppression.justification).toBe(
      'lab router, filter applied upstream'
    );
    // Other findings are unaffected.
    expect(kept.some((r) => r.ruleId === 'JUN-SYS-001' && !r.passed)).toBe(true);
  });

  test('JunOS: a directive aimed at a different set line does not suppress', () => {
    const text = [
      '# sentriflow-disable-next-line JUN-FW-001',
      ...base,
    ].join('\n');
    const { kept, suppressed } = scanWithSuppressions(text, 'juniper-junos');
    expect(suppressed).toHaveLength(0);
    expect(kept.some((r) => r.ruleId === 'JUN-FW-001' && !r.passed)).toBe(true);
  });

  // Fixture-driven: insert a directive right above a known set-format finding
  // and check that exactly that finding (now one line lower) is suppressed.
  const cases = [
    // `set service ssh port 22`. (The VYOS-FW-001 finding this case used, on a
    // zone's `from LAN firewall name LAN_IN` at line 44, was a false positive.)
    { vendor: 'vyos', fixture: 'vyos/basic-config-set.txt', ruleId: 'VYOS-SVC-003', line: 19 },
    {
      vendor: 'paloalto-panos',
      fixture: 'paloalto-panos/security-policy-set.txt',
      ruleId: 'PAN-SEC-001',
      line: 37,
    },
  ];
  for (const c of cases) {
    test(`${c.vendor}: disable-next-line suppresses the finding at the original set line`, () => {
      const lines = readFileSync(join(FIXTURES, c.fixture), 'utf-8').split('\n');
      const before = scanWithSuppressions(lines.join('\n'), c.vendor).kept.filter(
        (r) => r.ruleId === c.ruleId && !r.passed
      );
      expect(before.map((r) => r.loc?.startLine)).toContain(c.line);

      lines.splice(c.line, 0, `# sentriflow-disable-next-line ${c.ruleId} -- accepted`);
      const { kept, suppressed } = scanWithSuppressions(lines.join('\n'), c.vendor);
      expect(suppressed.map((s) => `${s.result.ruleId}@${s.result.loc?.startLine}`)).toEqual([
        `${c.ruleId}@${c.line + 1}`,
      ]);
      const remaining = kept.filter((r) => r.ruleId === c.ruleId && !r.passed);
      expect(remaining).toHaveLength(before.length - 1);
    });
  }
});
