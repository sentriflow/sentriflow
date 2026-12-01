// packages/rules-default/test/parser-evasion.test.ts
//
// Findings-level regressions for parser evasions: configuration written so
// that the parser used to hide it from the rules.

import { describe, test, expect } from 'bun:test';
import {
  SchemaAwareParser,
  RuleEngine,
  getVendor,
  ruleAppliesToVendor,
  MAX_LINE_LENGTH,
} from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { allRules } from '../src';
import { SnmpNoDefaultCommunity, VtyNoTelnet } from '../src/cisco/ios-rules';

/** Failing results (rule id and line) of the vendor's default rules plus `extra`. */
function failures(text: string, vendorId: string, extra: IRule[] = []): string[] {
  const rules = [...allRules.filter((rule) => ruleAppliesToVendor(rule, vendorId)), ...extra];
  const ast = new SchemaAwareParser({ vendor: getVendor(vendorId) }).parse(text);
  return new RuleEngine()
    .run(ast, rules)
    .filter((r) => !r.passed)
    .map((r) => `${r.ruleId} ${r.loc?.startLine ?? '?'} ${r.message}`)
    .sort();
}

describe('Over-long lines are still evaluated', () => {
  const pad = ' '.repeat(MAX_LINE_LENGTH + 52);
  const cisco = [SnmpNoDefaultCommunity, VtyNoTelnet];

  test('a padded SNMP community line is still flagged', () => {
    const plain = failures('snmp-server community public RW\n', 'cisco-ios', cisco);
    expect(plain.some((f) => f.startsWith('NET-SNMP-002 0 '))).toBe(true);
    expect(failures(`snmp-server community public RW${pad}\n`, 'cisco-ios', cisco)).toEqual(plain);
  });

  test('a padded VTY transport line is still flagged', () => {
    const config = (padding: string): string =>
      `line vty 0 4\n transport input telnet${padding}\n login local\n`;
    const plain = failures(config(''), 'cisco-ios', cisco);
    expect(plain).toContain('NET-MGMT-001 0 VTY allows Telnet. Configure "transport input ssh" only.');
    expect(failures(config(pad), 'cisco-ios', cisco)).toEqual(plain);
  });
});

describe('Set-format delete / deactivate are applied (gecko#64)', () => {
  const telnet = (findings: string[]): string[] =>
    findings.filter((f) => f.startsWith('JSON-JUNOS-002 '));
  const base = ['set system host-name R1', 'set system services ssh', 'set system services telnet'];

  test('active telnet is flagged', () => {
    expect(telnet(failures(base.join('\n'), 'juniper-junos'))).toHaveLength(1);
  });

  test('deactivated or deleted telnet produces no finding', () => {
    for (const operation of ['deactivate', 'delete']) {
      const config = [...base, `${operation} system services telnet`].join('\n');
      expect(telnet(failures(config, 'juniper-junos'))).toEqual([]);
    }
  });

  test('a deactivated subtree produces no findings in either format', () => {
    const set = [...base, 'deactivate system services'].join('\n');
    const brace = [
      'system {',
      '    host-name R1;',
      '    inactive: services {',
      '        ssh;',
      '        telnet;',
      '    }',
      '}',
    ].join('\n');
    expect(telnet(failures(set, 'juniper-junos'))).toEqual([]);
    expect(telnet(failures(brace, 'juniper-junos'))).toEqual([]);
    expect(failures(set, 'juniper-junos').map((f) => f.replace(/ \d+ /, ' '))).toEqual(
      failures(brace, 'juniper-junos').map((f) => f.replace(/ \d+ /, ' '))
    );
  });
});
