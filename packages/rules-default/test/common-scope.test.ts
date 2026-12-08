// packages/rules-default/test/common-scope.test.ts
//
// The common whole-configuration helpers read the document's facts
// (`documentOf`) instead of keeping their own caches keyed on the root array.
// A check called without the engine must answer as it does through the
// engine, and a fact must be computed once per document.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  ConfigDocument,
  RuleEngine,
  documentOf,
  SchemaAwareParser,
  compileJsonRule,
  getVendor,
  locOf,
  toRuleResults,
} from '@sentriflow/core';
import type { ConfigNode, Context, IRule, JsonRule, RuleResult } from '@sentriflow/core';
import { countingTree } from '../../core/test/helpers/work-counter';
import { absentFinding, judgeOnce, statementsMatching } from '../src/common/whole-config';
import { judgeWholeConfig, maskSecretLine, walkStatements } from '../src/common/secret-storage';
import { isTopLevel } from '../src/common/top-level';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

const parse = (vendor: string, text: string): ConfigNode[] => new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);

const fixture = (vendor: string, file: string): ConfigNode[] => parse(vendor, readFileSync(join(FIXTURES, vendor, file), 'utf8'));

const FIXTURE_TREES: readonly [string, () => ConfigNode[]][] = [
  ['cisco-ios/comprehensive-router.txt', () => fixture('cisco-ios', 'comprehensive-router.txt')],
  ['huawei-vrp/display-current-configuration.txt', () => fixture('huawei-vrp', 'display-current-configuration.txt')],
  ['juniper-junos/bgp-config.txt', () => fixture('juniper-junos', 'bgp-config.txt')],
];

/** Every node of the tree, virtual roots included, depth first in order. */
const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] =>
  roots.flatMap((node) => [node, ...allNodes(node.children)]);

const metadata = { level: 'warning', obu: 't', owner: 't' } as const;

const onceRule: IRule = {
  id: 'T-ONCE',
  vendor: 'common',
  metadata,
  check: judgeOnce((statements, anchor) => {
    const found: RuleResult[] = statementsMatching(statements, /^interface\b/i).map((s) => ({
      passed: true,
      message: 'interface present',
      ruleId: 'T-ONCE',
      nodeId: s.id,
      level: 'info',
      loc: locOf(s),
    }));
    if (statementsMatching(statements, /^banner\b/i).length === 0) {
      found.push(absentFinding('T-ONCE', anchor, 'warning', 'no banner', undefined));
    }
    return found;
  }),
};

const wholeRule: IRule = {
  id: 'T-WHOLE',
  vendor: 'common',
  metadata,
  check: judgeWholeConfig('T-WHOLE', 'no secret lines', (ast) => {
    const findings: { node: ConfigNode; level: 'warning'; message: string; masked: string }[] = [];
    walkStatements(ast, (node) => {
      if (/\b(?:password|secret|key)\b/i.test(node.id)) {
        findings.push({ node, level: 'warning', message: 'secret line', masked: maskSecretLine(node, undefined) });
      }
    });
    return findings;
  }),
};

describe('common whole-configuration helpers', () => {
  test('judgeOnce and judgeWholeConfig answer as before from a bare context', () => {
    for (const [name, tree] of FIXTURE_TREES) {
      for (const rule of [onceRule, wholeRule]) {
        const ast = tree();
        const viaEngine = new RuleEngine().run(ast, [rule]);
        const bare: Context = { getAst: () => ast };
        const direct = allNodes(ast).flatMap((node) => toRuleResults(rule.check(node, bare)));
        expect(viaEngine.length, `${name} ${rule.id}`).toBeGreaterThan(0);
        expect(direct, `${name} ${rule.id}`).toEqual(viaEngine);
        // Each wrapper keeps its own guard: it answers at the first statement only.
        const anchor = documentOf(bare)?.firstStatement();
        if (!anchor) throw new Error(`${name}: no first statement`);
        expect(toRuleResults(rule.check(anchor, bare)), `${name} ${rule.id} at the anchor`).toEqual(viaEngine);
        const elsewhere = allNodes(ast).filter((node) => node !== anchor);
        expect(elsewhere.length).toBeGreaterThan(0);
        for (const node of elsewhere) expect(toRuleResults(rule.check(node, bare)), `${name} ${rule.id} at ${node.id}`).toEqual([]);
      }
    }
  });

  test('judgeOnce and judgeWholeConfig answer nothing without a tree', () => {
    const [first] = fixture('cisco-ios', 'comprehensive-router.txt');
    if (!first) throw new Error('empty fixture');
    for (const rule of [onceRule, wholeRule]) expect(toRuleResults(rule.check(first, {}))).toEqual([]);
  });

  test('isTopLevel is a root test and reads no array', () => {
    const text = ['hostname r1', ...Array.from({ length: 200 }, (_, i) => `interface Gi0/${i}\n description d${i}`)].join('\n');
    const counted = countingTree(parse('cisco-ios', text));
    const context: Context = { getAst: () => counted.nodes };
    const roots = [...counted.nodes];
    const [group, firstSection] = roots;
    if (!group || !firstSection) throw new Error('unexpected tree');

    expect(isTopLevel(firstSection, context)).toBe(true);
    const before = counted.reads();
    for (const root of roots) expect(isTopLevel(root, context)).toBe(true);
    // One slot check per call (the document's parent link), not a scan of the 201 roots.
    expect(counted.reads() - before).toBeLessThanOrEqual(roots.length);

    // A statement inside a virtual root is not a root of the tree.
    expect(group.type).toBe('virtual_root');
    const [hostname] = group.children;
    const [description] = firstSection.children;
    if (!hostname || !description) throw new Error('unexpected tree');
    expect(isTopLevel(hostname, context)).toBe(false);
    expect(isTopLevel(description, context)).toBe(false);

    // Without a tree a check judges the node it is given; a node of another tree is not a root here.
    expect(isTopLevel(description, {})).toBe(true);
    expect(isTopLevel(description, undefined)).toBe(true);
    const [other] = parse('cisco-ios', 'interface Gi9/9');
    if (!other) throw new Error('unexpected tree');
    expect(isTopLevel(other, context)).toBe(false);
  });

  test('a JSON topLevelOnly rule is a root test and reads no array', () => {
    const rule = (topLevelOnly: boolean): IRule =>
      compileJsonRule({
        id: 'T-JSON-TOP',
        selector: 'interface',
        vendor: 'cisco-ios',
        topLevelOnly,
        check: { type: 'child_not_exists', selector: 'description' },
        metadata,
      } satisfies JsonRule);
    const scoped = rule(true);
    const unscoped = rule(false);
    const text = ['hostname r1', ...Array.from({ length: 200 }, (_, i) => `interface Gi0/${i}\n description d${i}`)].join('\n');
    const counted = countingTree(parse('cisco-ios', text));
    const context: Context = { getAst: () => counted.nodes };
    const sections = [...counted.nodes].filter((node) => node.type === 'section');
    const [first] = sections;
    if (!first) throw new Error('unexpected tree');
    scoped.check(first, context);
    const reads = (r: IRule): number => {
      const before = counted.reads();
      for (const node of sections) r.check(node, context);
      return counted.reads() - before;
    };
    // The scope test costs one slot check per call (the document's parent link), not a scan of the 201 roots.
    expect(reads(scoped) - reads(unscoped)).toBeLessThanOrEqual(sections.length);

    // Through the engine and from a bare context the rule judges top-level interfaces only.
    const ast = parse('cisco-ios', 'interface Gi0/1\nrouter eigrp 1\n interface Gi0/2\ninterface Gi0/3\n description d');
    const viaEngine = new RuleEngine().run(ast, [scoped]);
    expect(viaEngine.map((r) => [r.nodeId, r.passed])).toEqual([
      ['interface Gi0/1', false],
      ['interface Gi0/3', true],
    ]);
    const bare: Context = { getAst: () => ast };
    expect(allNodes(ast).flatMap((node) => (node.id.startsWith('interface') ? toRuleResults(scoped.check(node, bare)) : []))).toEqual(viaEngine);
    // A context that carries only the document has a tree too.
    const nested = ast[1]?.children[0];
    if (!nested) throw new Error('unexpected tree');
    const docOnly: Context = { doc: ConfigDocument.of(ast) };
    expect(toRuleResults(scoped.check(nested, docOnly))).toEqual([]);
    expect(allNodes(ast).flatMap((node) => (node.id.startsWith('interface') ? toRuleResults(scoped.check(node, docOnly)) : []))).toEqual(viaEngine);
    expect(isTopLevel(nested, docOnly)).toBe(false);
    // Without a tree a check judges the node it is given.
    expect(toRuleResults(scoped.check(nested, {})).map((r) => r.passed)).toEqual([false]);
  });

  test('the JSON top-level statements are computed once per document', () => {
    const rule = (id: string, selector: string): IRule =>
      compileJsonRule({
        id,
        selector: 'interface',
        vendor: 'cisco-ios',
        check: { type: 'top_level_exists', selector },
        metadata,
      } satisfies JsonRule);
    const ast = fixture('cisco-ios', 'comprehensive-router.txt');
    const results = new RuleEngine().run(ast, [rule('T-JSON-1', 'hostname'), rule('T-JSON-2', 'no ip http server')]);
    expect(results.length).toBeGreaterThan(2);
    expect(ConfigDocument.of(ast).computedFacts().get('json/top-level')).toBe(1);
  });
});
