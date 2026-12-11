// packages/rules-default/test/arista-scope.test.ts
//
// The Arista EOS and Cumulus Linux whole-configuration rules have
// `scope: 'config'`, and the Arista indexes are document facts. Calling the
// rules once at the anchor must give exactly what calling them on every node
// gave.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, documentOf, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample } from '../examples';
import type { ExampleVendor } from '../examples';
import { allAristaRules } from '../src/arista/eos-rules';
import { allCumulusRules } from '../src/cumulus/cumulus-rules';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

interface Family {
  name: string;
  vendor: ExampleVendor;
  dirs: readonly string[];
  rules: readonly IRule[];
  scoped: number;
  facts: readonly string[];
  header: string;
}

const FAMILIES: readonly Family[] = [
  {
    name: 'Arista EOS',
    vendor: 'arista',
    dirs: ['arista-eos'],
    rules: allAristaRules,
    scoped: 7,
    facts: [
      'arista-eos/spanning-tree',
      'arista-eos/overlay-activated',
      'arista-eos/evpn-activated',
      'arista-eos/aaa-lines',
      'arista-eos/interface-sections',
      'arista-eos/routed-default',
      'arista-eos/logging-lines',
    ],
    header: '! comment',
  },
  {
    name: 'Cumulus Linux',
    vendor: 'cumulus',
    dirs: ['cumulus-linux', 'cumulus-nvue-yaml'],
    rules: allCumulusRules,
    scoped: 4,
    facts: [],
    header: '# comment',
  },
];

const withoutScope = (rule: IRule): IRule => {
  const { scope: _scope, anchor: _anchor, ...rest } = rule;
  return rest;
};

const scoped = (rules: readonly IRule[]): IRule[] => rules.filter((rule) => rule.scope === 'config');

/** The engine masks secrets in `nodeId`; a direct call does not, so compare everything else. */
const unmasked = (results: readonly RuleResult[]): Omit<RuleResult, 'nodeId'>[] =>
  results.map(({ nodeId: _nodeId, ...rest }) => rest);

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((node) => [node, ...allNodes(node.children)]);

/** Every text the family is checked on: its fixtures and both texts of its examples. */
const texts = (family: Family): [string, string][] => {
  const found: [string, string][] = family.dirs.flatMap((dir) =>
    readdirSync(join(FIXTURES, dir)).map((file): [string, string] => [`${dir}/${file}`, readFileSync(join(FIXTURES, dir, file), 'utf8')])
  );
  const ids = new Set(family.rules.map((rule) => rule.id));
  for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
    if (!ids.has(id) || example.vendor !== family.vendor) continue;
    found.push([`${id} fail`, example.fail], [`${id} pass`, example.pass]);
  }
  return found;
};

describe.each(FAMILIES)('$name whole-configuration rules', (family) => {
  const scopedRules = scoped(family.rules);

  test('the rules that are meant to run once have a scope and no selector', () => {
    expect(scopedRules.length).toBe(family.scoped);
    expect(family.rules.filter((rule) => !rule.selector && !rule.selectors && rule.scope !== 'config')).toEqual([]);
    for (const rule of scopedRules) {
      expect(rule.selector, rule.id).toBeUndefined();
      expect(rule.selectors, rule.id).toBeUndefined();
    }
  });

  test('config-scope rules answer the same when called on every node', () => {
    const everyNode = family.rules.map(withoutScope);
    let compared = 0;
    for (const [name, text] of texts(family)) {
      const viaScope = new RuleEngine().run(parseExample(family.vendor, text), [...family.rules]);
      const viaEveryNode = new RuleEngine().run(parseExample(family.vendor, text), everyNode);
      expect(viaScope, name).toEqual(viaEveryNode);
      compared += viaScope.length;
    }
    expect(compared).toBeGreaterThan(0);
  });

  test('config-scope rules answer the same on unusual documents', () => {
    const everyNode = family.rules.map(withoutScope);
    const sample = texts(family)[0]?.[1] ?? '';
    const first = sample.split(/\r?\n/).find((line) => line.trim() !== '' && !/^[#!]/.test(line)) ?? 'x';
    const documents: [string, string][] = [
      ['empty', ''],
      ['blank lines', '\n\n'],
      ['comments only', `${family.header}\n${family.header}\n`],
      ['comments first', `${family.header}\n${sample}`],
      ['one line', first],
      ['first line indented', ` ${first}\n${sample}`],
    ];
    for (const [name, text] of documents) {
      const viaScope = new RuleEngine().run(parseExample(family.vendor, text), [...family.rules]);
      const viaEveryNode = new RuleEngine().run(parseExample(family.vendor, text), everyNode);
      expect(viaScope, name).toEqual(viaEveryNode);
    }
  });

  test('each fact is computed once per document', () => {
    const seen = new Set<string>();
    for (const [name, text] of texts(family)) {
      const doc = ConfigDocument.of(parseExample(family.vendor, text));
      new RuleEngine().run(doc, [...family.rules]);
      // Running again on the same document computes nothing again.
      new RuleEngine().run(doc, [...family.rules]);
      for (const [fact, count] of doc.computedFacts()) {
        if (!family.facts.includes(fact)) continue;
        expect(count, `${fact} on ${name}`).toBe(1);
        seen.add(fact);
      }
    }
    expect([...seen].sort()).toEqual([...family.facts].sort());
  });

  test('a check called without the engine still works', () => {
    const [name, text] = texts(family)[0] ?? [];
    if (!name || !text) throw new Error('no fixture');
    const ast = parseExample(family.vendor, text);
    const context: Context = { getAst: () => ast };
    const anchor = documentOf(context)?.firstStatement();
    if (!anchor) throw new Error('no first statement');
    for (const rule of scopedRules) {
      const viaEngine = new RuleEngine().run(ast, [rule]);
      expect(unmasked(toRuleResults(rule.check(anchor, context))), rule.id).toEqual(unmasked(viaEngine));
      // The wrapper keeps its own guard: any other node answers nothing.
      for (const node of allNodes(ast)) {
        if (node === anchor) continue;
        expect(toRuleResults(rule.check(node, context)), `${rule.id} at ${node.id}`).toEqual([]);
      }
      // No tree, no answer.
      expect(toRuleResults(rule.check(anchor, {})), `${rule.id} without a tree`).toEqual([]);
    }
  });
});

describe('Arista facts read from a bare context', () => {
  const byId = (id: string): IRule => {
    const rule = allAristaRules.find((candidate) => candidate.id === id);
    if (!rule) throw new Error(id);
    return rule;
  };
  const text = [
    'hostname r1',
    'spanning-tree mode mstp',
    'aaa authentication login default group tacacs+ local',
    'logging host 192.0.2.1',
    'interface Ethernet1',
    '   switchport mode access',
  ].join('\n');

  test.each(['ARI-STP-001', 'ARISTA-MGMT-008', 'ARISTA-LOG-003', 'ARISTA-DATA-004'])('%s gives the engine answer for each node', (id) => {
    const rule = byId(id);
    const ast = parseExample('arista', text);
    const viaEngine = new RuleEngine().run(ast, [rule]);
    const direct = allNodes(ast).flatMap((node) =>
      rule.selector && !node.id.toLowerCase().startsWith(rule.selector.toLowerCase().split(' ')[0] ?? '')
        ? []
        : toRuleResults(rule.check(node, { getAst: () => ast }))
    );
    expect(unmasked(direct)).toEqual(unmasked(viaEngine));
  });
});

describe('Arista rules called with a bare context', () => {
  // These read a fact of the tree they are given; with no tree they judge the node alone.
  const OWN_NODE = ['ARI-STP-001', 'ARISTA-MGMT-008', 'ARISTA-LOG-003', 'ARISTA-BGP-003', 'ARISTA-VXLAN-002'];
  const text = [
    'hostname r1',
    'spanning-tree mode mstp',
    'aaa authentication login default group tacacs+ local',
    'logging host 192.0.2.1',
    'interface Ethernet1',
    '   switchport mode access',
    'router bgp 65001',
    '   neighbor 192.0.2.9 remote-as 65002',
    '   neighbor 192.0.2.9 maximum-routes 0',
    '   address-family evpn',
    '      neighbor 192.0.2.9 activate',
  ].join('\n');
  const bare: Context = {};
  const run = (rule: IRule, node: ConfigNode, context: Context): RuleResult[] =>
    unmasked(toRuleResults(rule.check(node, context))) as RuleResult[];

  test('every rule answers a bare call without throwing, as it did with no tree', () => {
    const sources = [text, ...texts(FAMILIES[0]!).map(([, t]) => t)];
    for (const source of sources) {
      const ast = parseExample('arista', source);
      for (const node of allNodes(ast)) {
        for (const rule of allAristaRules) {
          if (rule.scope === 'config') continue;
          const reference: Context = { getAst: () => (OWN_NODE.includes(rule.id) ? [node] : []) };
          expect(run(rule, node, bare), `${rule.id} at ${node.id}`).toEqual(run(rule, node, reference));
        }
      }
    }
  });

  test('a rule that reads a fact of its own node tree judges the node alone', () => {
    const ast = parseExample('arista', text);
    const differing = new Set<string>();
    for (const node of allNodes(ast)) {
      for (const id of OWN_NODE) {
        const rule = allAristaRules.find((candidate) => candidate.id === id)!;
        const viaEmpty = run(rule, node, { getAst: () => [] });
        if (JSON.stringify(run(rule, node, bare)) !== JSON.stringify(viaEmpty)) differing.add(id);
      }
    }
    expect([...differing].sort()).toEqual([...OWN_NODE].sort());
  });

  test('the single-node answers are the ones recorded for 0.17.0', () => {
    const [stp, aaa, logging] = ['ARI-STP-001', 'ARISTA-MGMT-008', 'ARISTA-LOG-003'].map((id) => allAristaRules.find((r) => r.id === id)!);
    const ast = parseExample('arista', text);
    const node = (prefix: string): ConfigNode => allNodes(ast).find((n) => n.id.startsWith(prefix))!;
    expect(run(stp!, node('spanning-tree'), bare).map((r) => [r.passed, r.message])).toEqual([[true, expect.stringContaining('mstp')]]);
    expect(run(aaa!, node('aaa'), bare).map((r) => r.passed)).toEqual([false]);
    expect(run(logging!, node('logging'), bare).map((r) => r.passed)).toEqual([false]);
  });
});

describe('Cumulus whole-configuration rules at the engine level', () => {
  test('each scoped rule is called once per file', () => {
    const family = FAMILIES[1]!;
    const calls = new Map<string, number>();
    const counted = family.rules.map((rule) =>
      rule.scope === 'config'
        ? { ...rule, check: (node: ConfigNode, context: Context) => (calls.set(rule.id, (calls.get(rule.id) ?? 0) + 1), rule.check(node, context)) }
        : rule
    );
    let files = 0;
    for (const [, source] of texts(family).slice(0, 7)) {
      calls.clear();
      new RuleEngine().run(parseExample(family.vendor, source), counted);
      files++;
      for (const rule of scoped(family.rules)) expect(calls.get(rule.id) ?? 0, rule.id).toBeLessThanOrEqual(1);
    }
    expect(files).toBeGreaterThan(0);
  });
});
