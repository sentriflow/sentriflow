// packages/rules-default/test/brace-scope.test.ts
//
// The Junos, VyOS and PAN-OS rules read placement and enclosing blocks from
// the document. JUN-SEC-002 judges the whole configuration (`scope: 'config'`),
// the VyOS rules that judged top-level stanzas only say `at: 'top'`, and the
// routing-options state of the Junos rules is a fact of the document.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, RuleEngine, SchemaAwareParser, getVendor, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample } from '../examples';
import type { ExampleVendor } from '../examples';
import { allJuniperRules, JunosBgpAsNumber, JunosSecretStorage } from '../src/juniper/junos-rules';
import { allPaloAltoRules, AntiVirusRequired } from '../src/paloalto/panos-rules';
import { allVyosRules } from '../src/vyos/vyos-rules';
import { isTopLevel } from '../src/common/top-level';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

const fixtureTexts = (dir: string): [string, string][] =>
  readdirSync(join(FIXTURES, dir))
    .filter((name) => name.endsWith('.txt'))
    .map((name) => [`${dir}/${name}`, readFileSync(join(FIXTURES, dir, name), 'utf8')]);

const exampleTexts = (vendor: ExampleVendor): [string, string][] =>
  Object.entries(RULE_EXAMPLES)
    .filter(([, ex]) => ex.vendor === vendor)
    .flatMap(([id, ex]) => [[`${id} fail`, ex.fail] as [string, string], [`${id} pass`, ex.pass] as [string, string]]);

const parseFixture = (dir: string, text: string): ConfigNode[] => new SchemaAwareParser({ vendor: getVendor(dir) }).parse(text);

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((node) => [node, ...allNodes(node.children)]);

/** What a result says, for comparing two runs. */
const said = (results: RuleResult[]): unknown[] => results.map((r) => ({ ...r }));

const withoutScope = (rule: IRule): IRule => ({ ...rule, scope: undefined, anchor: undefined });

describe('Junos', () => {
  const JUNOS_TREES: [string, () => ConfigNode[]][] = [
    ...fixtureTexts('juniper-junos').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseFixture('juniper-junos', text)]),
    ...exampleTexts('junos').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseExample('junos', text)]),
    ['an empty document', () => parseFixture('juniper-junos', '')],
    ['comments only', () => parseFixture('juniper-junos', '# one\n# two\n')],
    ['a snippet', () => new SchemaAwareParser({ vendor: getVendor('juniper-junos'), source: 'snippet' }).parse('system {\n    root-authentication {\n        encrypted-password "$9$abcdef";\n    }\n}\n')],
  ];

  test('JUN-SEC-002 is a config-scope rule', () => {
    expect(JunosSecretStorage.scope).toBe('config');
  });

  test('config-scope rules answer the same when called on every node', () => {
    let judged = 0;
    for (const [name, tree] of JUNOS_TREES) {
      const scoped = new RuleEngine().run(tree(), [JunosSecretStorage]);
      const everyNode = new RuleEngine().run(tree(), [withoutScope(JunosSecretStorage)]);
      expect({ name, results: said(scoped) }).toEqual({ name, results: said(everyNode) });
      judged += scoped.length;
    }
    expect(judged).toBeGreaterThan(0);
  });

  test('each fact is computed once per document', () => {
    for (const [name, text] of fixtureTexts('juniper-junos')) {
      const ast = parseFixture('juniper-junos', text);
      new RuleEngine().run(ast, allJuniperRules);
      const counts = ConfigDocument.of(ast).computedFacts();
      for (const [fact, n] of counts) if (fact.startsWith('juniper/')) expect({ name, fact, n }).toEqual({ name, fact, n: 1 });
    }
    const ast = parseFixture('juniper-junos', readFileSync(join(FIXTURES, 'juniper-junos', 'bgp-config.txt'), 'utf8'));
    new RuleEngine().run(ast, [JunosBgpAsNumber]);
    expect(ConfigDocument.of(ast).computedFacts().get('juniper/routing-run')).toBe(1);
  });

  test('a check called without the engine still works', () => {
    const ast = parseFixture('juniper-junos', readFileSync(join(FIXTURES, 'juniper-junos', 'bgp-config.txt'), 'utf8'));
    const bare: Context = { getAst: () => ast };
    for (const rule of [JunosSecretStorage, JunosBgpAsNumber]) {
      const viaEngine = new RuleEngine().run(ast, [rule]);
      const direct = allNodes(ast).flatMap((node) => {
        const selector = rule.selector;
        if (typeof selector === 'string' && !node.id.toLowerCase().startsWith(selector)) return [];
        return toRuleResults(rule.check(node, bare));
      });
      expect(said(direct)).toEqual(said(viaEngine));
    }
    // A direct call on a node other than the anchor judges nothing.
    const second = allNodes(ast)[1];
    if (!second) throw new Error('unexpected tree');
    expect(toRuleResults(JunosSecretStorage.check(second, bare))).toEqual([]);
  });
});

describe('VyOS', () => {
  const atTop = allVyosRules.filter((rule) => rule.at === 'top');
  /** The rules as they were: no `at`, and the nested-node test in the body. */
  const asBefore = atTop.map(
    (rule): IRule => ({ ...rule, at: undefined, check: (node, context) => (isTopLevel(node, context) ? rule.check(node, context) : []) })
  );

  test('the rules that judge top-level stanzas say so', () => {
    expect(atTop.length).toBe(19);
  });

  test("at: 'top' gives what the body test gave", () => {
    const trees: [string, () => ConfigNode[]][] = [
      ...fixtureTexts('vyos').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseFixture('vyos', text)]),
      ...exampleTexts('vyos').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseExample('vyos', text)]),
      [
        'nested nodes of the same names',
        () =>
          parseFixture(
            'vyos',
            'service {\n    dns {\n        dynamic {\n            interface pppoe0 {\n                service dyn {\n                    host-name example.net\n                }\n            }\n        }\n    }\n}\nsystem {\n    host-name r1\n}\nfirewall {\n    name A {\n        rule 1 {\n            action accept\n        }\n    }\n}\nzone-policy {\n    zone Z {\n        from W {\n            firewall {\n                name A\n            }\n        }\n    }\n}\n'
          ),
      ],
    ];
    let results = 0;
    for (const [name, tree] of trees) {
      const now = new RuleEngine().run(tree(), atTop);
      const before = new RuleEngine().run(tree(), asBefore);
      expect({ name, results: said(now) }).toEqual({ name, results: said(before) });
      results += now.length;
    }
    expect(results).toBeGreaterThan(50);
  });
});

describe('PAN-OS', () => {
  const PAN_TREES: [string, () => ConfigNode[]][] = [
    ...fixtureTexts('paloalto-panos').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseFixture('paloalto-panos', text)]),
    ...exampleTexts('paloalto').map(([name, text]): [string, () => ConfigNode[]] => [name, () => parseExample('paloalto', text)]),
  ];

  test('rules that read enclosing blocks give the same through the engine and from a bare context', () => {
    let judged = 0;
    for (const [name, tree] of PAN_TREES) {
      const ast = tree();
      const viaEngine = new RuleEngine().run(ast, allPaloAltoRules);
      const doc = ConfigDocument.of(ast);
      const bare: Context = { getAst: () => ast };
      const viaDoc: Context = { doc };
      const direct = (context: Context): string[] =>
        doc
          .statements()
          .flatMap((node) =>
            allPaloAltoRules.flatMap((rule) =>
              [rule.selector, ...(rule.selectors ?? [])].some((sel) => typeof sel === 'string' && sel !== '' && (node.id.toLowerCase() === sel.toLowerCase() || node.id.toLowerCase().startsWith(`${sel.toLowerCase()} `)))
                ? toRuleResults(rule.check(node, context))
                : []
            )
          )
          .map((r) => JSON.stringify(r))
          .sort();
      const engine = viaEngine.map((r) => JSON.stringify(r)).sort();
      expect({ name, results: direct(bare) }).toEqual({ name, results: engine });
      expect({ name, results: direct(viaDoc) }).toEqual({ name, results: engine });
      judged += viaEngine.length;
    }
    expect(judged).toBeGreaterThan(0);
  });

  test('a profile rule without a tree judges the node it is given', () => {
    const [node] = parseExample('paloalto', RULE_EXAMPLES['PAN-PROF-001']?.fail ?? '');
    if (!node) throw new Error('unexpected tree');
    expect(() => AntiVirusRequired.check(node, {})).not.toThrow();
  });
});
