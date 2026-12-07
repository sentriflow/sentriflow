// packages/rules-default/test/extreme-scope.test.ts
//
// The EXOS and VOSS whole-configuration rules have `scope: 'config'` and read
// their line indexes from document facts. Calling them once at the anchor must
// give exactly what calling them on every node gave.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, documentOf, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample } from '../examples';
import type { ExampleVendor } from '../examples';
import { allExosRules } from '../src/extreme/exos-rules';
import { allVossRules } from '../src/extreme/voss-rules';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

interface Family {
  name: string;
  vendor: ExampleVendor;
  dir: string;
  rules: readonly IRule[];
  fact: string;
}

const FAMILIES: readonly Family[] = [
  { name: 'EXOS', vendor: 'exos', dir: 'extreme-exos', rules: allExosRules, fact: 'extreme-exos/index' },
  { name: 'VOSS', vendor: 'voss', dir: 'extreme-voss', rules: allVossRules, fact: 'extreme-voss/index' },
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
  const found: [string, string][] = readdirSync(join(FIXTURES, family.dir)).map((file) => [
    file,
    readFileSync(join(FIXTURES, family.dir, file), 'utf8'),
  ]);
  const ids = new Set(family.rules.map((rule) => rule.id));
  for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
    if (!ids.has(id) || example.vendor !== family.vendor) continue;
    found.push([`${id} fail`, example.fail], [`${id} pass`, example.pass]);
  }
  return found;
};

const header = (family: Family): string => (family.vendor === 'exos' ? '# Module Switch configuration' : '! comment');

describe.each(FAMILIES)('$name whole-configuration rules', (family) => {
  const scopedRules = scoped(family.rules);

  test('the rules that are meant to run once have a scope and no selector', () => {
    expect(scopedRules.length).toBe(family.vendor === 'exos' ? 33 : 27);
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
      const ast = parseExample(family.vendor, text);
      const viaScope = new RuleEngine().run(ast, [...family.rules]);
      const viaEveryNode = new RuleEngine().run(parseExample(family.vendor, text), everyNode);
      expect(viaScope, name).toEqual(viaEveryNode);
      compared += viaScope.length;
    }
    expect(compared).toBeGreaterThan(0);
  });

  test('config-scope rules answer the same on unusual documents', () => {
    const everyNode = family.rules.map(withoutScope);
    const sample = readFileSync(join(FIXTURES, family.dir, readdirSync(join(FIXTURES, family.dir))[0]!), 'utf8');
    const first = sample.split(/\r?\n/).find((line) => line.trim() !== '' && !/^[#!]/.test(line)) ?? 'x';
    const documents: [string, string][] = [
      ['empty', ''],
      ['blank lines', '\n\n'],
      ['comments only', `${header(family)}\n${header(family)}\n`],
      ['comments first', `${header(family)}\n${sample}`],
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
    const largest = texts(family)
      .filter(([name]) => name.endsWith('.txt'))
      .sort((a, b) => b[1].length - a[1].length)[0];
    if (!largest) throw new Error('no fixture');
    const doc = ConfigDocument.of(parseExample(family.vendor, largest[1]));
    const results = new RuleEngine().run(doc, [...family.rules]);
    expect(results.length).toBeGreaterThan(0);
    expect(doc.computedFacts().get(family.fact)).toBe(1);
    // Running again on the same document computes nothing again.
    new RuleEngine().run(doc, [...family.rules]);
    expect(doc.computedFacts().get(family.fact)).toBe(1);
  });

  test('a check called without the engine still works', () => {
    const [name, text] = texts(family).find(([file]) => file.endsWith('basic-config.txt')) ?? [];
    if (!name || !text) throw new Error('no basic fixture');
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
