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
