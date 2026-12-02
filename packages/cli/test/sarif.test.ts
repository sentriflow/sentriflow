// packages/cli/test/sarif.test.ts

// Define __VERSION__ before importing sarif module (injected by build in production)
declare global {
  var __VERSION__: string;
}
globalThis.__VERSION__ = '0.0.0-test';

import { describe, expect, test } from 'bun:test';
import { generateSarif, generateMultiFileSarif } from '../src/sarif';
import type { IRule, RuleResult, Tag } from '@sentriflow/core';
import { PaloAltoPANOSSchema, RuleEngine, SchemaAwareParser, ruleDocsUrl } from '@sentriflow/core';
import { SecurityRuleLogging } from '../../rules-default/src/paloalto/panos-rules';

describe('SARIF Formatter', () => {
  const mockRule: IRule = {
    id: 'TEST-001',
    selector: 'interface',
    vendor: 'common',
    category: 'authentication',
    metadata: {
      level: 'error',
      obu: 'Security',
      owner: 'Test',
      description: 'Test rule description',
      remediation: 'Fix the issue',
      tags: [
        { type: 'security', label: 'credential-exposure' },
        { type: 'compliance', label: 'NIST-PR.AC', text: 'Access Control' },
      ],
    },
    check: () => ({
      passed: false,
      message: 'Test failure',
      ruleId: 'TEST-001',
      nodeId: 'test-node',
      level: 'error',
    }),
  };

  const mockResult: RuleResult = {
    passed: false,
    message: 'Password found in plaintext',
    ruleId: 'TEST-001',
    nodeId: 'interface GigabitEthernet1',
    level: 'error',
    loc: { startLine: 10, endLine: 10 },
  };

  describe('generateSarif', () => {
    test('includes category in rule properties', () => {
      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [mockRule]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.id).toBe('TEST-001');
      expect(sarifRule.properties).toBeDefined();
      expect(sarifRule.properties.category).toBe('authentication');
    });

    test('includes tags in rule properties', () => {
      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [mockRule]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.tags).toBeDefined();
      expect(sarifRule.properties.tags).toContain('credential-exposure');
      expect(sarifRule.properties.tags).toContain('NIST-PR.AC');
    });

    test('handles rules with array category', () => {
      const ruleWithArrayCategory: IRule = {
        ...mockRule,
        category: ['authentication', 'encryption'],
      };

      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [ruleWithArrayCategory]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.category).toEqual(['authentication', 'encryption']);
    });

    test('handles rules without category', () => {
      const ruleWithoutCategory: IRule = {
        id: 'TEST-002',
        selector: 'interface',
        metadata: {
          level: 'warning',
          obu: 'Operations',
          owner: 'Test',
        },
        check: () => ({
          passed: true,
          message: 'OK',
          ruleId: 'TEST-002',
          nodeId: 'test',
          level: 'info',
        }),
      };

      const result: RuleResult = {
        passed: true,
        message: 'OK',
        ruleId: 'TEST-002',
        nodeId: 'test',
        level: 'info',
      };

      const sarifOutput = generateSarif(
        [result],
        'test.cfg',
        [ruleWithoutCategory]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      // Rule without category or tags should not have properties
      expect(sarifRule.properties).toBeUndefined();
    });
  });

  describe('generateMultiFileSarif', () => {
    test('includes category in multi-file SARIF output', () => {
      const fileResults = [
        {
          filePath: 'config1.cfg',
          results: [mockResult],
        },
        {
          filePath: 'config2.cfg',
          results: [{ ...mockResult, nodeId: 'interface GigabitEthernet2' }],
        },
      ];

      const sarifOutput = generateMultiFileSarif(fileResults, [mockRule]);
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.category).toBe('authentication');
      expect(sarifRule.properties.tags).toContain('credential-exposure');
    });
  });
});

describe('SARIF regions for fixed rules', () => {
  test('PAN-SEC-001 yields a single-line region on the offending rule entry', () => {
    const config = [
      'rulebase {',
      '    security {',
      '        rules {',
      '            ok-rule {',
      '                log-end yes;',
      '            }',
      '            no-log-rule {',
      '                action allow;',
      '                log-end no;',
      '            }',
      '        }',
      '    }',
      '}',
      '',
    ].join('\n');
    const ast = new SchemaAwareParser({ vendor: PaloAltoPANOSSchema }).parse(config);
    const results = new RuleEngine().run(ast, [SecurityRuleLogging]).filter((r) => !r.passed);
    const sarif = JSON.parse(generateSarif(results, 'fw.conf', [SecurityRuleLogging], { sourceText: config }));
    const region = sarif.runs[0].results[0].locations[0].physicalLocation.region;
    expect(region).toEqual({ startLine: 7, endLine: 7 });
  });
});

describe('SARIF rule documentation links', () => {
  const mk = (id: string): IRule => ({
    id,
    selector: 'interface',
    vendor: 'common',
    metadata: { level: 'error', obu: 'Security', owner: 'Test', description: 'd', remediation: 'Fix it' },
    check: () => ({ passed: true, message: '', ruleId: id, nodeId: '', level: 'error' }),
  });

  type DriverRule = { id: string; helpUri?: string; help?: { text: string; markdown: string } };
  const driverRules = (rules: IRule[]): DriverRule[] =>
    JSON.parse(generateSarif([], 'x.cfg', rules)).runs[0].tool.driver.rules as DriverRule[];

  test('built-in ids get helpUri and help; custom ids do not', () => {
    const rules = driverRules([mk('CISCO-SEC-001'), mk('my-rule')]);
    const url = ruleDocsUrl('CISCO-SEC-001')!;
    expect(rules[0]!.helpUri).toBe(url);
    expect(rules[0]!.help!.text).toBe(`Fix it\n\nSee ${url}`);
    expect(rules[0]!.help!.markdown).toBe(`Fix it\n\n[Rule documentation](${url})`);
    expect(rules[1]!.helpUri).toBeUndefined();
    expect(rules[1]!.help).toBeUndefined();
  });

  test('a custom rule id shaped like a built-in one gets no link', () => {
    const rules = driverRules([mk('ACME-SEC-001')]);
    expect(rules[0]!.id).toBe('ACME-SEC-001');
    expect(rules[0]!.helpUri).toBeUndefined();
    expect(rules[0]!.help).toBeUndefined();
  });

  test('a built-in rule without remediation gets only the link', () => {
    const rule = mk('CISCO-SEC-001');
    const { remediation: _dropped, ...metadata } = rule.metadata;
    const rules = driverRules([{ ...rule, metadata }]);
    const url = ruleDocsUrl('CISCO-SEC-001')!;
    expect(rules[0]!.helpUri).toBe(url);
    expect(rules[0]!.help).toEqual({ text: `See ${url}`, markdown: `[Rule documentation](${url})` });
  });
});
