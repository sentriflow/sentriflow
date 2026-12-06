// packages/core/test/json-top-level-checks.test.ts
// JSON checks that read the top-level statements of the configuration, such
// as a global default that changes what a block-level rule should report.

import { describe, expect, test } from 'bun:test';
import Ajv from 'ajv';
import { RuleEngine } from '../src/engine/Runner';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema, getVendor } from '../src/parser/vendors';
import { compileJsonRule, isAbortedRuleResult, validateJsonRule } from '../src/json-rules';
import type { JsonCheck, JsonRule } from '../src/json-rules';
import type { Context, RuleResult } from '../src/types/IRule';
import { toRuleResults } from '../src/types/IRule';
import ruleSchema from '../src/json-rules/schema.json';

const ios = new SchemaAwareParser({ vendor: CiscoIOSSchema });
const metadata = { level: 'warning', obu: 't', owner: 't' } as const;

const portfast: JsonRule = {
  id: 'T-PF',
  selector: 'interface',
  vendor: 'cisco-ios',
  check: {
    type: 'and',
    conditions: [
      { type: 'child_matches', selector: 'switchport mode', pattern: '^switchport\\s+mode\\s+access\\s*$', flags: 'i' },
      { type: 'child_not_exists', selector: 'spanning-tree portfast' },
      { type: 'top_level_not_exists', selector: 'spanning-tree portfast default' },
    ],
  },
  metadata,
};

const run = (rule: JsonRule, text: string, parser = ios): RuleResult[] =>
  new RuleEngine().run(parser.parse(text), [compileJsonRule(rule)]);

/**
 * Whether `check` holds on the one node `selector` matches in `text`. A JSON
 * check states the failure condition, so it holds when the rule fails; an
 * aborted evaluation is neither.
 */
const holds = (check: JsonCheck, text: string, selector: string, parser = ios): boolean => {
  const results = run({ id: 'T-TOP', selector, check, metadata }, text, parser);
  expect(results).toHaveLength(1);
  const result = results[0];
  if (!result) throw new Error('no result');
  expect(isAbortedRuleResult(result)).toBe(false);
  return !result.passed;
};

describe('JSON top-level checks', () => {
  test('a global default passes the port', () => {
    const port = 'interface Gi1/0/1\n switchport mode access\n';
    const withDefault = run(portfast, `spanning-tree portfast default\n${port}`);
    expect(withDefault.map((r) => r.passed)).toEqual([true]);

    const without = run(portfast, port);
    expect(without).toHaveLength(1);
    expect(without[0]?.passed).toBe(false);
    expect(without[0]?.nodeId).toBe('interface Gi1/0/1');
  });

  test('top_level_matches and top_level_contains read only top-level statements', () => {
    const top = 'hostname R1\nlogging host 192.0.2.10\n';
    const nested = 'hostname R1\ninterface Gi1\n logging host 192.0.2.10\n';
    const matches: JsonCheck = { type: 'top_level_matches', selector: 'logging host', pattern: '192\\.0\\.2\\.' };
    const contains: JsonCheck = { type: 'top_level_contains', selector: 'logging host', text: '192.0.2.10' };

    expect(holds(matches, top, 'hostname')).toBe(true);
    expect(holds(matches, nested, 'hostname')).toBe(false);
    expect(holds(contains, top, 'hostname')).toBe(true);
    expect(holds(contains, nested, 'hostname')).toBe(false);

    // The selector picks the statements; the pattern and text judge only those.
    expect(holds({ ...matches, selector: 'hostname' }, top, 'hostname')).toBe(false);
    expect(holds({ ...contains, selector: 'hostname' }, top, 'hostname')).toBe(false);
    // `top_level_contains` ignores case, like `child_contains`.
    expect(holds({ type: 'top_level_contains', selector: 'logging', text: 'HOST 192.0.2.10' }, top, 'hostname')).toBe(true);
    // The matched node is one of the statements when it is top level.
    expect(holds({ type: 'top_level_exists', selector: 'hostname' }, top, 'hostname')).toBe(true);
    // Selectors compare words, as everywhere else.
    expect(holds({ type: 'top_level_exists', selector: 'logging  host' }, top, 'hostname')).toBe(true);
  });

  test('statements inside a virtual root count as top level', () => {
    const vrp = new SchemaAwareParser({ vendor: getVendor('huawei-vrp') });
    const text = 'sysname R1\n#\ninfo-center loghost 192.0.2.10\n#\ninterface GigabitEthernet0/0/1\n description Uplink\n#\n';
    const ast = vrp.parse(text);
    expect(ast.some((n) => n.type === 'virtual_root' && n.children.some((c) => c.id.startsWith('info-center')))).toBe(true);

    expect(holds({ type: 'top_level_exists', selector: 'info-center loghost' }, text, 'interface', vrp)).toBe(true);
    expect(holds({ type: 'top_level_not_exists', selector: 'info-center loghost' }, text, 'interface', vrp)).toBe(false);
    expect(holds({ type: 'top_level_exists', selector: 'description' }, text, 'interface', vrp)).toBe(false);
  });

  test('locate.where can read top-level statements', () => {
    const rule: JsonRule = {
      ...portfast,
      locate: { selector: 'switchport', where: { type: 'top_level_not_exists', selector: 'spanning-tree portfast default' } },
    };
    const results = run(rule, 'interface Gi1/0/1\n switchport mode access\n');
    expect(results).toHaveLength(1);
    expect(results[0]?.passed).toBe(false);
    expect(results[0]?.nodeId).toBe('switchport mode access');

    // Only `where` reads the top-level statements.
    const whereOnly: JsonRule = {
      ...rule,
      check: { type: 'child_not_exists', selector: 'spanning-tree portfast' },
    };
    expect(run(whereOnly, 'interface Gi1/0/1\n switchport mode access\n')[0]?.nodeId).toBe('switchport mode access');
    expect(run(whereOnly, 'spanning-tree portfast default\ninterface Gi1/0/1\n switchport mode access\n')[0]?.nodeId).toBe(
      'interface Gi1/0/1'
    );
  });

  test('without an AST the result is aborted', () => {
    const node = ios.parse('interface Gi1/0/1\n switchport mode access\n').find((n) => n.id.startsWith('interface'));
    if (!node) throw new Error('no interface node');
    const results = toRuleResults(compileJsonRule(portfast).check(node, {} as Context));
    expect(results).toHaveLength(1);
    const result = results[0];
    expect(result?.passed).toBe(false);
    expect(result?.level).toBe('error');
    expect(result?.message).toContain('T-PF');
    expect(result && isAbortedRuleResult(result)).toBe(true);
  });

  test('the schema and the validator accept the new checks and reject unknown fields', () => {
    const validate = new Ajv({ strict: false, allErrors: true }).compile(ruleSchema);
    const rule = (check: unknown) => ({ id: 'T-TOP', selector: 'interface', check, metadata });
    const file = (check: unknown) => ({ version: '1.0', rules: [rule(check)] });

    const accepted: unknown[] = [
      { type: 'top_level_exists', selector: 'spanning-tree portfast default' },
      { type: 'top_level_not_exists', selector: 'spanning-tree portfast default' },
      { type: 'top_level_matches', selector: 'logging host', pattern: '^logging host 192\\.0\\.2\\.', flags: 'i' },
      { type: 'top_level_matches', selector: 'logging host', pattern: '192\\.0\\.2\\.' },
      { type: 'top_level_contains', selector: 'logging host', text: '192.0.2.10' },
      { type: 'not', condition: { type: 'top_level_exists', selector: 'aaa new-model' } },
    ];
    for (const check of accepted) {
      expect(validateJsonRule(rule(check)).valid).toBe(true);
      expect(validate(file(check))).toBe(true);
    }

    const rejected: unknown[] = [
      { type: 'top_level_exists' },
      { type: 'top_level_exists', selector: 'aaa new-model', text: 'x' },
      { type: 'top_level_not_exists' },
      { type: 'top_level_not_exists', selector: 'aaa new-model', pattern: 'x' },
      { type: 'top_level_matches', selector: 'logging host' },
      { type: 'top_level_matches', selector: 'logging host', pattern: 'x', text: 'y' },
      { type: 'top_level_contains', selector: 'logging host' },
      { type: 'top_level_contains', selector: 'logging host', text: 'x', flags: 'i' },
      { type: 'top_level_exists', selector: 5 },
    ];
    for (const check of rejected) {
      expect(validateJsonRule(rule(check)).valid).toBe(false);
      expect(validate(file(check))).toBe(false);
    }

    // An unsafe pattern is rejected like any other.
    expect(validateJsonRule(rule({ type: 'top_level_matches', selector: 'x', pattern: '(a+)+$' })).valid).toBe(false);
    expect(() => compileJsonRule(rule({ type: 'top_level_matches', selector: 'x', pattern: '(a+)+$' }) as JsonRule)).toThrow();
  });
});

describe('JSON top-level checks in combination', () => {
  /** Whether each rule's check holds on the one interface (`aborted` when the evaluation failed). */
  const outcomes = (checks: Record<string, JsonCheck>, text: string): Record<string, boolean | 'aborted'> => {
    const rules = Object.entries(checks).map(([id, check]) => compileJsonRule({ id, selector: 'interface', check, metadata }));
    const results = new RuleEngine().run(ios.parse(text), rules);
    expect(results).toHaveLength(rules.length);
    return Object.fromEntries(results.map((r) => [r.ruleId, isAbortedRuleResult(r) ? 'aborted' : !r.passed]));
  };
  const port = 'interface Gi1\n description Uplink\n';

  test('two selectors on one configuration, in one rule', () => {
    const both: JsonCheck = {
      type: 'and',
      conditions: [
        { type: 'top_level_exists', selector: 'aaa new-model' },
        { type: 'top_level_not_exists', selector: 'ntp server' },
      ],
    };
    expect(outcomes({ 'T-BOTH': both }, `aaa new-model\n${port}`)).toEqual({ 'T-BOTH': true });
    expect(outcomes({ 'T-BOTH': both }, `aaa new-model\nntp server 192.0.2.1\n${port}`)).toEqual({ 'T-BOTH': false });
    expect(outcomes({ 'T-BOTH': both }, `ntp server 192.0.2.1\n${port}`)).toEqual({ 'T-BOTH': false });
  });

  test('two selectors on one configuration, across two rules', () => {
    const checks: Record<string, JsonCheck> = {
      'T-AAA': { type: 'top_level_exists', selector: 'aaa new-model' },
      'T-NTP': { type: 'top_level_exists', selector: 'ntp server' },
    };
    expect(outcomes(checks, `aaa new-model\n${port}`)).toEqual({ 'T-AAA': true, 'T-NTP': false });
    expect(outcomes(checks, `ntp server 192.0.2.1\n${port}`)).toEqual({ 'T-AAA': false, 'T-NTP': true });
  });

  test('contains and matches checks that share a selector, a text or a pattern', () => {
    const checks: Record<string, JsonCheck> = {
      'T-C1': { type: 'top_level_contains', selector: 'logging host', text: '192.0.2.10' },
      'T-C2': { type: 'top_level_contains', selector: 'logging host', text: '198.51.100.7' },
      'T-C3': { type: 'top_level_contains', selector: 'ntp server', text: '192.0.2.10' },
      'T-M1': { type: 'top_level_matches', selector: 'logging host', pattern: '192\\.0\\.2\\.10$' },
      'T-M2': { type: 'top_level_matches', selector: 'logging host', pattern: '198\\.51\\.100\\.7$' },
      'T-M3': { type: 'top_level_matches', selector: 'ntp server', pattern: '192\\.0\\.2\\.10$' },
    };
    // Same text or pattern under another selector: only the selector present answers true.
    expect(outcomes(checks, `logging host 192.0.2.10\n${port}`)).toEqual({
      'T-C1': true,
      'T-C2': false,
      'T-C3': false,
      'T-M1': true,
      'T-M2': false,
      'T-M3': false,
    });
    expect(outcomes(checks, `ntp server 192.0.2.10\n${port}`)).toEqual({
      'T-C1': false,
      'T-C2': false,
      'T-C3': true,
      'T-M1': false,
      'T-M2': false,
      'T-M3': true,
    });
  });

  test('a top-level check inside or and inside not', () => {
    const checks: Record<string, JsonCheck> = {
      'T-OR': {
        type: 'or',
        conditions: [
          { type: 'child_exists', selector: 'shutdown' },
          { type: 'top_level_exists', selector: 'aaa new-model' },
        ],
      },
      'T-NOT': { type: 'not', condition: { type: 'top_level_exists', selector: 'ntp server' } },
    };
    expect(outcomes(checks, `aaa new-model\n${port}`)).toEqual({ 'T-OR': true, 'T-NOT': true });
    expect(outcomes(checks, `ntp server 192.0.2.1\n${port}`)).toEqual({ 'T-OR': false, 'T-NOT': false });
  });

  test('top_level_matches applies flags and reads the statement as written', () => {
    const text = `Logging Host 192.0.2.10\n${port}`;
    const checks: Record<string, JsonCheck> = {
      'T-FLAGS': { type: 'top_level_matches', selector: 'logging host', pattern: '^logging host 192', flags: 'i' },
      'T-CASE': { type: 'top_level_matches', selector: 'logging host', pattern: '^logging host 192' },
      'T-AS-WRITTEN': { type: 'top_level_matches', selector: 'logging host', pattern: '^Logging Host 192' },
    };
    expect(outcomes(checks, text)).toEqual({ 'T-FLAGS': true, 'T-CASE': false, 'T-AS-WRITTEN': true });
    // The pattern reads the statement id, where a run of spaces is one space.
    const spaced = `logging host  192.0.2.10\n${port}`;
    expect(
      outcomes(
        {
          'T-ONE': { type: 'top_level_matches', selector: 'logging host', pattern: 'host 192' },
          'T-TWO': { type: 'top_level_matches', selector: 'logging host', pattern: 'host {2}192' },
        },
        spaced
      )
    ).toEqual({ 'T-ONE': true, 'T-TWO': false });
  });

  test('a rule without top-level checks does not read the AST', () => {
    const node = ios.parse(port).find((n) => n.id.startsWith('interface'));
    if (!node) throw new Error('no interface node');
    let reads = 0;
    const ctx = { getAst: () => (reads++, [node]) } as unknown as Context;
    compileJsonRule({ id: 'T-CHILD', selector: 'interface', check: { type: 'child_exists', selector: 'shutdown' }, metadata }).check(node, ctx);
    expect(reads).toBe(0);
    compileJsonRule({ id: 'T-TOP', selector: 'interface', check: { type: 'top_level_exists', selector: 'x' }, metadata }).check(node, ctx);
    expect(reads).toBe(1);
  });
});
