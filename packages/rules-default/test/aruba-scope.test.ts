// packages/rules-default/test/aruba-scope.test.ts
//
// The Aruba whole-configuration rules have `scope: 'config'` and read the
// platform index from a document fact. Calling them once at the anchor must
// give exactly what calling them on every node gave.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, documentOf, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample } from '../examples';
import type { ExampleVendor } from '../examples';
import { allArubaRules } from '../src/aruba';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

interface Family {
  name: string;
  vendor: ExampleVendor;
  dir: string;
}

const FAMILIES: readonly Family[] = [
  { name: 'AOS-CX', vendor: 'aoscx', dir: 'aruba-aoscx' },
  { name: 'AOS-Switch', vendor: 'aosswitch', dir: 'aruba-aosswitch' },
  { name: 'WLC', vendor: 'arubawlc', dir: 'aruba-wlc' },
];

/** The one selector-less rule that judges every statement too (it fails the equivalence test), so it keeps running on every node. */
const PER_NODE = ['ARU-SEC-003'];

const withoutScope = (rule: IRule): IRule => {
  const { scope: _scope, anchor: _anchor, ...rest } = rule;
  return rest;
};

const scopedRules = allArubaRules.filter((rule) => rule.scope === 'config');

/** The engine masks secrets in `nodeId`; a direct call does not, so compare everything else. */
const unmasked = (results: readonly RuleResult[]): Omit<RuleResult, 'nodeId'>[] =>
  results.map(({ nodeId: _nodeId, ...rest }) => rest);

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((node) => [node, ...allNodes(node.children)]);

/** Every text of a platform: its fixtures and both texts of its examples. */
const texts = (family: Family): [string, string][] => {
  const found: [string, string][] = readdirSync(join(FIXTURES, family.dir)).map((file) => [
    file,
    readFileSync(join(FIXTURES, family.dir, file), 'utf8'),
  ]);
  const ids = new Set(allArubaRules.map((rule) => rule.id));
  for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
    if (!ids.has(id) || example.vendor !== family.vendor) continue;
    found.push([`${id} fail`, example.fail], [`${id} pass`, example.pass]);
  }
  return found;
};

describe('Aruba whole-configuration rules', () => {
  test('the rules that judge the whole configuration have a scope and no selector', () => {
    expect(scopedRules.length).toBe(26);
    expect(scopedRules.map((rule) => rule.id)).toContain('ARU-AAA-003');
    const unscoped = allArubaRules.filter((rule) => !rule.selector && !rule.selectors && rule.scope !== 'config');
    expect(unscoped.map((rule) => rule.id)).toEqual(PER_NODE);
    for (const rule of scopedRules) {
      expect(rule.selector, rule.id).toBeUndefined();
      expect(rule.selectors, rule.id).toBeUndefined();
    }
  });

  describe.each(FAMILIES)('$name', (family) => {
    test('config-scope rules answer the same when called on every node', () => {
      const everyNode = allArubaRules.map(withoutScope);
      let compared = 0;
      for (const [name, text] of texts(family)) {
        const viaScope = new RuleEngine().run(parseExample(family.vendor, text), [...allArubaRules]);
        const viaEveryNode = new RuleEngine().run(parseExample(family.vendor, text), everyNode);
        expect(viaScope, name).toEqual(viaEveryNode);
        compared += viaScope.length;
      }
      expect(compared).toBeGreaterThan(0);
    });

    test('config-scope rules answer the same on unusual documents', () => {
      const everyNode = allArubaRules.map(withoutScope);
      const sample = readFileSync(join(FIXTURES, family.dir, readdirSync(join(FIXTURES, family.dir))[0]!), 'utf8');
      const first = sample.split(/\r?\n/).find((line) => line.trim() !== '' && !/^[#!;]/.test(line)) ?? 'x';
      const documents: [string, string][] = [
        ['empty', ''],
        ['blank lines', '\n\n'],
        ['comments only', '! comment\n! comment\n'],
        ['comments first', `! comment\n${sample}`],
        ['one line', first],
        ['first line indented', ` ${first}\n${sample}`],
      ];
      for (const [name, text] of documents) {
        const viaScope = new RuleEngine().run(parseExample(family.vendor, text), [...allArubaRules]);
        const viaEveryNode = new RuleEngine().run(parseExample(family.vendor, text), everyNode);
        expect(viaScope, name).toEqual(viaEveryNode);
      }
    });
  });

  test('each fact is computed once per document', () => {
    for (const family of FAMILIES) {
      const largest = texts(family)
        .filter(([name]) => name.endsWith('.txt'))
        .sort((a, b) => b[1].length - a[1].length)[0];
      if (!largest) throw new Error('no fixture');
      const doc = ConfigDocument.of(parseExample(family.vendor, largest[1]));
      new RuleEngine().run(doc, [...allArubaRules]);
      expect(doc.computedFacts().get('aruba/index'), family.name).toBe(1);
      new RuleEngine().run(doc, [...allArubaRules]);
      expect(doc.computedFacts().get('aruba/index'), family.name).toBe(1);
    }
  });

  test('a check called without the engine still works', () => {
    for (const family of FAMILIES) {
      const [name, text] = texts(family)[0] ?? [];
      if (!name || !text) throw new Error('no fixture');
      const ast = parseExample(family.vendor, text);
      const context: Context = { getAst: () => ast };
      const anchor = documentOf(context)?.firstStatement();
      if (!anchor) throw new Error('no first statement');
      for (const rule of scopedRules) {
        const viaEngine = new RuleEngine().run(ast, [rule]);
        expect(unmasked(toRuleResults(rule.check(anchor, context))), `${family.name} ${rule.id}`).toEqual(unmasked(viaEngine));
        for (const node of allNodes(ast)) {
          if (node === anchor) continue;
          expect(toRuleResults(rule.check(node, context)), `${rule.id} at ${node.id}`).toEqual([]);
        }
        expect(toRuleResults(rule.check(anchor, {})), `${rule.id} without a tree`).toEqual([]);
      }
    }
  });

  test('a configuration of another Aruba platform gets one call and no result', () => {
    const aoscx = readFileSync(join(FIXTURES, 'aruba-aoscx', 'basic-interface.txt'), 'utf8');
    const ast = parseExample('aoscx', aoscx);
    const platformOnly = scopedRules.filter((rule) => rule.id.startsWith('AOSSW-') && rule.id !== 'AOSSW-SEC-004');
    expect(platformOnly.length).toBeGreaterThan(0);
    for (const rule of platformOnly) {
      let calls = 0;
      const counted: IRule = {
        ...rule,
        check: (node, context) => {
          calls++;
          return rule.check(node, context);
        },
      };
      const results = new RuleEngine().run(ast, [counted]);
      expect(calls, rule.id).toBe(1);
      expect(results.filter((r) => r.ruleId === rule.id), rule.id).toEqual([]);
    }
  });
});
