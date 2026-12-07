// packages/rules-default/test/mikrotik-scope.test.ts
//
// The MikroTik rules that judge a path by its RouterOS defaults run once per
// document (`scope: 'config'`) at the first node of their path, or at the first
// path line when the path is absent. The FortiGate block index and the MikroTik
// path index are document facts. Results must equal those of the same rules
// called on every node.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample, type ExampleVendor } from '../examples';
import { allMikroTikRules } from '../src/mikrotik/routeros-rules';
import { allFortinetRules } from '../src/fortinet/fortigate-rules';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

const familyRules: IRule[] = [...allMikroTikRules, ...allFortinetRules];
const familyIds = new Set(familyRules.map((rule) => rule.id));
const configScope = familyRules.filter((rule) => rule.scope === 'config');
const mikrotik = allMikroTikRules.filter((rule) => rule.scope === 'config');

/** The same rule as it ran before it had a scope: on every node. */
const everyNode = (rule: IRule): IRule => {
  const { scope: _scope, anchor: _anchor, ...rest } = rule;
  return rest;
};

interface Input {
  name: string;
  vendor: ExampleVendor;
  text: string;
}

const inputs: Input[] = [];
for (const [dir, vendor] of [['mikrotik-routeros', 'mikrotik'], ['fortinet-fortigate', 'fortinet']] as const) {
  for (const file of readdirSync(join(FIXTURES, dir)).sort()) {
    inputs.push({ name: `${dir}/${file}`, vendor, text: readFileSync(join(FIXTURES, dir, file), 'utf8') });
  }
}
for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
  if (!familyIds.has(id) || (example.vendor !== 'mikrotik' && example.vendor !== 'fortinet')) continue;
  inputs.push({ name: `${id} fail`, vendor: example.vendor, text: example.fail });
  inputs.push({ name: `${id} pass`, vendor: example.vendor, text: example.pass });
}

// Documents with an unusual first statement: absent, split or not path-first.
const ABSENT = '/system identity\nset name=r1\n';
const SPLIT = '/ip service\nset telnet disabled=yes\n/system identity\nset name=r1\n/ip service\nset ssh disabled=no\n';
const NOT_PATH_FIRST = '# comment\nfoo bar\n/system identity\nset name=r1\n';
const unusual: Input[] = [
  { name: 'mikrotik empty', vendor: 'mikrotik', text: '' },
  { name: 'mikrotik comments only', vendor: 'mikrotik', text: '# one\n# two\n' },
  { name: 'mikrotik absent path', vendor: 'mikrotik', text: ABSENT },
  { name: 'mikrotik split path', vendor: 'mikrotik', text: SPLIT },
  { name: 'mikrotik first line is not a path line', vendor: 'mikrotik', text: NOT_PATH_FIRST },
  { name: 'mikrotik no path line at all', vendor: 'mikrotik', text: 'foo bar\nbaz\n' },
  { name: 'mikrotik terse', vendor: 'mikrotik', text: '/ip service set telnet disabled=yes\n/system identity set name=r1\n' },
  { name: 'fortinet empty', vendor: 'fortinet', text: '' },
  { name: 'fortinet fragment', vendor: 'fortinet', text: 'config system ntp\n    set ntpsync disable\nend\n' },
];
inputs.push(...unusual);

const runAll = (roots: ConfigNode[], rules: IRule[]) => new RuleEngine().run(roots, rules);
const run = (text: string, rules: IRule[] = mikrotik) => runAll(parseExample('mikrotik', text), rules);

const largest = (dir: string): string => {
  const files = readdirSync(join(FIXTURES, dir)).map((file) => join(FIXTURES, dir, file));
  return files.sort((a, b) => readFileSync(b).length - readFileSync(a).length)[0]!;
};

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((n) => [n, ...allNodes(n.children)]);

describe('MikroTik and FortiGate whole-configuration rules', () => {
  test('every selector-less rule has a config scope', () => {
    expect(mikrotik).toHaveLength(18);
    const unscoped = familyRules.filter((rule) => !rule.selector && !(rule.selectors?.length) && rule.scope !== 'config');
    expect(unscoped.map((rule) => rule.id)).toEqual([]);
    expect(configScope).toHaveLength(18);
  });

  test('config-scope rules answer the same when called on every node', () => {
    expect(inputs.length).toBeGreaterThan(50);
    for (const { name, vendor, text } of inputs) {
      expect(runAll(parseExample(vendor, text), familyRules), name).toEqual(
        runAll(parseExample(vendor, text), familyRules.map(everyNode))
      );
    }
  });

  test('a path that is absent reports from the first path line, marked absent', () => {
    const results = run(ABSENT).filter((r) => !r.passed && r.absent === true);
    expect(results.length).toBeGreaterThan(5);
    const roots = parseExample('mikrotik', ABSENT);
    const first = ConfigDocument.of(roots).firstStatement()!;
    for (const r of results) {
      expect(r.nodeId, r.ruleId).toBe(first.id);
      expect(r.message, r.ruleId).toContain('is not configured; RouterOS defaults apply.');
    }
    // The path that is present is judged where it is, and is not marked absent.
    const identity = run(ABSENT, [allMikroTikRules.find((r) => r.id === 'MIK-SYS-001')!]);
    expect(identity.some((r) => r.absent === true)).toBe(false);
    // One call per rule, whatever the path.
    expect(run(ABSENT, mikrotik.map(everyNode))).toEqual(run(ABSENT));
  });

  test('a path split over two blocks reports once, from the first', () => {
    const rule = allMikroTikRules.find((r) => r.id === 'MIK-SEC-002')!;
    const roots = parseExample('mikrotik', SPLIT);
    const doc = ConfigDocument.of(roots);
    const owner = rule.anchor!(doc)!;
    expect(owner).toBe(doc.firstStatement()!);
    const viaEngine = runAll(roots, [rule]);
    expect(viaEngine.length).toBeGreaterThan(0);
    expect(new Set(viaEngine.map((r) => r.nodeId)).size).toBeLessThanOrEqual(viaEngine.length);
    const second = allNodes(roots).filter((n) => n.id.trim().toLowerCase() === '/ip service')[1]!;
    expect(second).not.toBe(owner);
    expect(toRuleResults(rule.check(second, { getAst: () => roots }))).toEqual([]);
    expect(viaEngine).toEqual(runAll(roots, [everyNode(rule)]));
  });

  test('a file whose first line is not a path line', () => {
    const roots = parseExample('mikrotik', NOT_PATH_FIRST);
    const doc = ConfigDocument.of(roots);
    const first = doc.firstStatement()!;
    const results = runAll(roots, mikrotik);
    expect(results).toEqual(runAll(roots, mikrotik.map(everyNode)));
    // Absent paths report from the first path line, not from the first statement.
    const absent = results.filter((r) => r.absent === true);
    expect(absent.length).toBeGreaterThan(0);
    for (const r of absent) {
      expect(r.nodeId).not.toBe(first.id);
      expect(r.nodeId.trim()).toBe('/system identity');
    }
    // No path line at all: nothing to report from, so no result and no call.
    expect(run('foo bar\nbaz\n')).toEqual([]);
  });

  test('each fact is computed once per document', () => {
    for (const [dir, vendor, fact] of [
      ['mikrotik-routeros', 'mikrotik', 'mikrotik-routeros/paths'],
      ['fortinet-fortigate', 'fortinet', 'fortinet-fortigate/blocks'],
    ] as const) {
      const roots = parseExample(vendor, readFileSync(largest(dir), 'utf8'));
      runAll(roots, familyRules);
      const counts = ConfigDocument.of(roots).computedFacts();
      expect(counts.get(fact), `${dir} ${fact}`).toBe(1);
      for (const [name, n] of counts) if (name.startsWith('mikrotik-') || name.startsWith('fortinet-')) expect(n, `${dir} ${name}`).toBe(1);
    }
  });

  test('a check called without the engine still works', () => {
    const roots = parseExample('mikrotik', readFileSync(largest('mikrotik-routeros'), 'utf8'));
    const bare: Context = { getAst: () => roots };
    const doc = ConfigDocument.of(roots);
    for (const id of ['MIK-SYS-001', 'MIK-SEC-002', 'MIK-FW-001']) {
      const rule = allMikroTikRules.find((r) => r.id === id)!;
      const viaEngine = runAll(roots, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      const anchor = rule.anchor!(doc)!;
      expect(toRuleResults(rule.check(anchor, bare)), id).toEqual(viaEngine);
      for (const node of allNodes(roots).filter((n) => n !== anchor)) {
        expect(toRuleResults(rule.check(node, bare)), `${id} at ${node.id}`).toEqual([]);
      }
    }
    // FortiGate rules that read the block fact through a bare context: the
    // absent-block path (reported at `config system global`) and a present block.
    const text = 'config system global\n    set hostname fw1\nend\nconfig system ntp\n    set ntpsync disable\nend\n';
    const fgt = parseExample('fortinet', text);
    const fgtBare: Context = { getAst: () => fgt };
    for (const id of ['FGT-SYS-002', 'FGT-HA-001', 'FGT-LOG-001']) {
      const rule = allFortinetRules.find((r) => r.id === id)!;
      const viaEngine = runAll(fgt, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      const direct = allNodes(fgt)
        .filter((n) => n.id.toLowerCase().startsWith(rule.selector!))
        .flatMap((n) => toRuleResults(rule.check(n, fgtBare)));
      expect(direct, id).toEqual(viaEngine);
    }
  });
});
