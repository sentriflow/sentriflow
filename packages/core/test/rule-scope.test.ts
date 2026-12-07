// packages/core/test/rule-scope.test.ts

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema, ConfigDocument, RuleEngine, SchemaAwareParser } from '../src';
import type { ConfigNode, IRule, RuleCheckResult, RuleResult } from '../src';

const parse = (text: string, source: 'base' | 'snippet' = 'base'): ConfigNode[] =>
  new SchemaAwareParser({ vendor: CiscoIOSSchema, source }).parse(text);

const CONFIG = [
  'hostname r1',
  ...Array.from({ length: 50 }, (_, i) => `interface Gi0/${i}\n description port ${i}\n shutdown`),
].join('\n');

const result = (id: string, node: ConfigNode): RuleResult => ({
  passed: false,
  message: `${id} at ${node.id}`,
  ruleId: id,
  nodeId: node.id,
  level: 'warning',
  loc: node.loc,
});

/** A rule that records the nodes it is called at. */
function counting(
  id: string,
  fields: Partial<IRule> = {},
  check: (node: ConfigNode) => RuleCheckResult = (node) => result(id, node)
): IRule & { calls: ConfigNode[] } {
  const calls: ConfigNode[] = [];
  return {
    id,
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    ...fields,
    check: (node) => {
      calls.push(node);
      return check(node);
    },
    calls,
  };
}

const nodeCount = (roots: ConfigNode[]): number =>
  roots.reduce((n, node) => n + 1 + nodeCount(node.children), 0);

describe('rule scope', () => {
  test('a config-scope rule is called once, at the first statement', () => {
    const rule = counting('TEST-CFG', { scope: 'config' });
    const results = new RuleEngine().run(parse(CONFIG), [rule]);
    expect(rule.calls.map((n) => n.id)).toEqual(['hostname r1']);
    expect(results.map((r) => r.nodeId)).toEqual(['hostname r1']);
  });

  test('an anchor chooses the node', () => {
    const roots = parse(CONFIG);
    const rule = counting('TEST-ANCHOR', { scope: 'config', anchor: (doc) => doc.byFirstWord('interface')[3] });
    new RuleEngine().run(roots, [rule]);
    expect(rule.calls.map((n) => n.id)).toEqual(['interface Gi0/3']);
  });

  test('no call when the anchor is undefined', () => {
    const rule = counting('TEST-NONE', { scope: 'config', anchor: () => undefined });
    expect(new RuleEngine().run(parse(CONFIG), [rule])).toEqual([]);
    expect(rule.calls).toEqual([]);
  });

  test('no call when the anchor is a node of another tree', () => {
    const other = parse('hostname r2');
    const rule = counting('TEST-OTHER', { scope: 'config', anchor: () => ConfigDocument.of(other).firstStatement() });
    expect(new RuleEngine().run(parse(CONFIG), [rule])).toEqual([]);
    expect(rule.calls).toEqual([]);
  });

  test('an empty document calls no config-scope rule', () => {
    const rule = counting('TEST-EMPTY', { scope: 'config' });
    const plain = counting('TEST-PLAIN');
    expect(new RuleEngine().run(parse(''), [rule, plain])).toEqual([]);
    expect(rule.calls).toEqual([]);
  });

  test('a snippet document calls it at its first statement', () => {
    const roots = parse(' description uplink\n shutdown\n', 'snippet');
    const first = ConfigDocument.of(roots).firstStatement();
    expect(first).toBeDefined();
    const rule = counting('TEST-SNIPPET', { scope: 'config' });
    new RuleEngine().run(roots, [rule]);
    expect(rule.calls).toEqual([first as ConfigNode]);
  });

  test('results keep the order a selector-less rule gave', () => {
    const roots = parse(CONFIG);
    const first = ConfigDocument.of(roots).firstStatement();
    const guarded = (id: string) => (node: ConfigNode): RuleCheckResult => (node === first ? result(id, node) : []);
    const make = (scoped: boolean): IRule[] => [
      counting('TEST-A'),
      counting('TEST-B', scoped ? { scope: 'config' } : {}, guarded('TEST-B')),
      counting('TEST-C', { selector: 'hostname' }),
      counting('TEST-D', scoped ? { scope: 'config' } : {}, guarded('TEST-D')),
    ];
    const scoped = new RuleEngine().run(roots, make(true));
    const everywhere = new RuleEngine().run(roots, make(false));
    expect(scoped).toEqual(everywhere);
    expect(scoped.slice(1, 5).map((r) => r.ruleId)).toEqual(['TEST-A', 'TEST-B', 'TEST-D', 'TEST-C']);
  });

  test('config-scope rules merge into the selector-less rules in rule order', () => {
    const roots = parse(CONFIG);
    const first = ConfigDocument.of(roots).firstStatement();
    const guarded = (id: string) => (node: ConfigNode): RuleCheckResult => (node === first ? result(id, node) : []);
    const make = (scoped: boolean): IRule[] => [
      counting('TEST-B', scoped ? { scope: 'config' } : {}, guarded('TEST-B')),
      counting('TEST-A'),
      counting('TEST-D', scoped ? { scope: 'config' } : {}, guarded('TEST-D')),
      counting('TEST-E'),
    ];
    const scoped = new RuleEngine().run(roots, make(true));
    expect(scoped).toEqual(new RuleEngine().run(roots, make(false)));
    expect(scoped.filter((r) => r.nodeId === 'hostname r1').map((r) => r.ruleId)).toEqual(['TEST-B', 'TEST-A', 'TEST-D', 'TEST-E']);
  });

  test("at: 'top' skips nested matches", () => {
    const roots = parse('hostname r1\nservice password-encryption\ninterface Gi0/1\n service-policy input P\n');
    const rule = counting('TEST-TOP', { selector: 'service', at: 'top' });
    new RuleEngine().run(roots, [rule]);
    expect(rule.calls.map((n) => n.id)).toEqual(['service password-encryption']);
    expect(roots[0]?.type).toBe('virtual_root');

    const everywhere = counting('TEST-TOP-ALL', { at: 'top' });
    new RuleEngine().run(roots, [everywhere]);
    expect(everywhere.calls.map((n) => n.id)).toEqual(['hostname r1', 'service password-encryption', 'interface Gi0/1']);
  });

  test('a selector-less rule without a scope still runs on every node', () => {
    const roots = parse(CONFIG);
    const rule = counting('TEST-EVERY', {}, () => []);
    new RuleEngine().run(roots, [rule]);
    expect(rule.calls.length).toBe(nodeCount(roots));
    expect(rule.calls.some((n) => n.type === 'virtual_root')).toBe(true);
  });

  test('a throwing anchor is an execution error, not a crash', () => {
    const roots = parse(CONFIG);
    const rule = counting('TEST-THROW', {
      scope: 'config',
      anchor: () => {
        throw new Error('no anchor');
      },
    });
    const results = new RuleEngine().run(roots, [rule]);
    expect(rule.calls).toEqual([]);
    expect(results).toEqual([
      {
        passed: false,
        message: 'Rule execution error: no anchor',
        ruleId: 'TEST-THROW',
        nodeId: 'hostname r1',
        level: 'error',
        loc: ConfigDocument.of(roots).firstStatement()?.loc,
      },
    ]);
    expect(new RuleEngine().run(parse(''), [rule])).toEqual([]);
  });

  test('with timeout protection a throwing anchor goes through the executor', () => {
    const errors: string[] = [];
    const engine = new RuleEngine({ enableTimeoutProtection: true, executionOptions: { onError: (id) => errors.push(id) } });
    const rule = counting('TEST-ANCHOR-TIMED', {
      scope: 'config',
      anchor: () => {
        throw new Error('secret /home/user/path');
      },
    });
    const results = engine.run(parse(CONFIG), [rule]);
    expect(rule.calls).toEqual([]);
    expect(results.map((r) => [r.message, r.nodeId, r.level])).toEqual([
      ['Rule TEST-ANCHOR-TIMED failed to execute. Check rule implementation.', 'hostname r1', 'error'],
    ]);
    expect(errors).toEqual(['TEST-ANCHOR-TIMED']);
    expect(engine.getExecutor()?.getStats().rulesExecuted).toBe(1);
  });

  test('with timeout protection a config-scope check goes through the executor', () => {
    const errors: string[] = [];
    const engine = new RuleEngine({ enableTimeoutProtection: true, executionOptions: { onError: (id) => errors.push(id) } });
    const rule = counting('TEST-CHECK-TIMED', { scope: 'config' }, () => {
      throw new Error('broken check');
    });
    const results = engine.run(parse(CONFIG), [rule]);
    expect(rule.calls.length).toBe(1);
    expect(results.map((r) => r.message)).toEqual(['Rule TEST-CHECK-TIMED failed to execute. Check rule implementation.']);
    expect(errors).toEqual(['TEST-CHECK-TIMED']);
  });

  test('timeout protection calls a config-scope rule once', () => {
    const rule = counting('TEST-TIMED', { scope: 'config' });
    const results = new RuleEngine({ enableTimeoutProtection: true }).run(parse(CONFIG), [rule]);
    expect(rule.calls.map((n) => n.id)).toEqual(['hostname r1']);
    expect(results.length).toBe(1);
  });
});
