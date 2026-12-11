// packages/rules-default/test/huawei-scope.test.ts
//
// The Huawei VRP whole-configuration rules have `scope: 'config'` and read
// their indexes from document facts. Calling them once at the anchor must give
// exactly what calling them on every node gave.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, documentOf, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample } from '../examples';
import { allHuaweiRules } from '../src/huawei/vrp-rules';

const DIR = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures', 'huawei-vrp');
const FACTS = ['huawei-vrp/matching', 'huawei-vrp/global-matching', 'huawei-vrp/global-text', 'huawei-vrp/ospf-index'];

const withoutScope = (rule: IRule): IRule => {
  const { scope: _scope, anchor: _anchor, ...rest } = rule;
  return rest;
};

const scoped = allHuaweiRules.filter((rule) => rule.scope === 'config');

/** The engine masks secrets in `nodeId`; a direct call does not, so compare everything else. */
const unmasked = (results: readonly RuleResult[]): Omit<RuleResult, 'nodeId'>[] =>
  results.map(({ nodeId: _nodeId, ...rest }) => rest);

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((node) => [node, ...allNodes(node.children)]);

const parse = (text: string): ConfigNode[] => parseExample('huawei', text);

/** Every text the family is checked on: its fixtures and both texts of its examples. */
const texts = (): [string, string][] => {
  const found: [string, string][] = readdirSync(DIR).map((file) => [file, readFileSync(join(DIR, file), 'utf8')]);
  for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
    if (example.vendor !== 'huawei') continue;
    found.push([`${id} fail`, example.fail], [`${id} pass`, example.pass]);
  }
  return found;
};

/** The global lines of a fixture printed indented after a version banner, as `display current-configuration` does. */
const indentedAfterBanner = (text: string): string => {
  const lines = text.split(/\r?\n/).filter((line) => !line.startsWith('!') && line.trim() !== '' && line.trim() !== '#');
  return ['[V200R003C00]', '#', ...lines.map((line) => ` ${line}`)].join('\n');
};

const same = (name: string, text: string): number => {
  const viaScope = new RuleEngine().run(parse(text), [...allHuaweiRules]);
  const viaEveryNode = new RuleEngine().run(parse(text), allHuaweiRules.map(withoutScope));
  expect(viaScope, name).toEqual(viaEveryNode);
  return viaScope.length;
};

describe('Huawei VRP whole-configuration rules', () => {
  test('the rules that are meant to run once have a scope and no selector', () => {
    expect(scoped.map((rule) => rule.id).sort()).toEqual(['HUAWEI-LOG-002', 'HUAWEI-SEC-001', 'HUAWEI-SYS-001', 'HUAWEI-SYS-002', 'HUAWEI-SYS-004']);
    expect(allHuaweiRules.filter((rule) => !rule.selector && !rule.selectors && rule.scope !== 'config')).toEqual([]);
    for (const rule of scoped) {
      expect(rule.selector, rule.id).toBeUndefined();
      expect(rule.selectors, rule.id).toBeUndefined();
    }
  });

  test('config-scope rules answer the same when called on every node', () => {
    let compared = 0;
    for (const [name, text] of texts()) compared += same(name, text);
    expect(compared).toBeGreaterThan(0);
  });

  test('config-scope rules answer the same on global lines printed indented after a version banner', () => {
    let compared = 0;
    let wholeJudged = 0;
    for (const [name, text] of texts().filter(([file]) => file.endsWith('.txt'))) {
      const indented = indentedAfterBanner(text);
      compared += same(`${name} indented`, indented);
      const results = new RuleEngine().run(parse(indented), [...allHuaweiRules]);
      wholeJudged += results.filter((r) => scoped.some((rule) => rule.id === r.ruleId)).length;
    }
    expect(compared).toBeGreaterThan(0);
    // `sysname` is nested under the banner, not a top-level statement.
    const doc = ConfigDocument.of(parse(indentedAfterBanner(readFileSync(join(DIR, 'display-current-configuration.txt'), 'utf8'))));
    expect(doc.topLevel().some((node) => /^sysname\b/i.test(node.id))).toBe(false);
    expect(doc.statements().some((node) => /^sysname\b/i.test(node.id))).toBe(true);
    // The nested marker makes the input whole: the rules judge it instead of passing it as a fragment.
    expect(wholeJudged).toBeGreaterThan(0);
  });

  test('config-scope rules answer the same on unusual documents', () => {
    const sample = readFileSync(join(DIR, 'basic-config.txt'), 'utf8');
    const first = sample.split(/\r?\n/).find((line) => line.trim() !== '' && !/^[#!]/.test(line)) ?? 'sysname X';
    const documents: [string, string][] = [
      ['empty', ''],
      ['blank lines', '\n\n'],
      ['comments only', '#\n#\n'],
      ['comments first', `#\n${sample}`],
      ['one line', first],
      ['first line indented', ` ${first}\n${sample}`],
    ];
    for (const [name, text] of documents) same(name, text);
  });

  test('each fact is computed once per document', () => {
    const docs = texts()
      .filter(([name]) => name.endsWith('.txt'))
      .map(([, text]) => ConfigDocument.of(parse(text)));
    for (const doc of docs) {
      new RuleEngine().run(doc, [...allHuaweiRules]);
      new RuleEngine().run(doc, [...allHuaweiRules]);
    }
    const seen = new Set<string>();
    for (const doc of docs) {
      for (const [name, count] of doc.computedFacts()) {
        if (!FACTS.includes(name)) continue;
        seen.add(name);
        expect(count, name).toBe(1);
      }
    }
    expect([...seen].sort()).toEqual([...FACTS].sort());
  });

  test('a check called without the engine still works', () => {
    const text = readFileSync(join(DIR, 'display-current-configuration.txt'), 'utf8');
    const ast = parse(text);
    const context: Context = { getAst: () => ast };
    const anchor = documentOf(context)?.firstStatement();
    if (!anchor) throw new Error('no first statement');
    for (const rule of scoped) {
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

  test('a rule that reads a fact answers the same with and without the engine', () => {
    let compared = 0;
    for (const id of ['HUAWEI-NTP-001', 'HUAWEI-IF-005', 'HUAWEI-OSPF-003']) {
      const rule = allHuaweiRules.find((r) => r.id === id);
      if (!rule) throw new Error(id);
      for (const [name, text] of texts()) {
        const ast = parse(text);
        const context: Context = { getAst: () => ast };
        const viaEngine = unmasked(new RuleEngine().run(ast, [rule]));
        const direct = allNodes(ast).flatMap((node) => unmasked(toRuleResults(rule.check(node, context))));
        // A direct call ignores the selector, so it may say more on nodes the engine would skip; it must say everything the engine says.
        for (const result of viaEngine) expect(direct, `${id} ${name}`).toContainEqual(result);
        compared += viaEngine.length;
      }
    }
    expect(compared).toBeGreaterThan(0);
  });
});
