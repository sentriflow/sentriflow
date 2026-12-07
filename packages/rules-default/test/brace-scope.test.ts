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
import { allJuniperRules, JunosBgpAsNumber, JunosInterfaceDescription, JunosRpkiValidation, JunosSecretStorage, JunosSnmpV3Required } from '../src/juniper/junos-rules';
import { allPaloAltoRules, AntiVirusRequired } from '../src/paloalto/panos-rules';
import { allVyosRules } from '../src/vyos/vyos-rules';
import { isTopLevel } from '../src/common/top-level';
import { countingTree } from '../../core/test/helpers/work-counter';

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

describe('Junos placement', () => {
  test('JUN-IF-001 and JUN-BGP-007 read a few slots per call on a nested node, not the roots', () => {
    const filler = Array.from({ length: 400 }, (_, i) => `snmp {\n    community c${i} {\n        authorization read-only;\n    }\n}\n`).join('');
    const text = `${filler}interfaces {\n    ge-0/0/0 {\n        unit 0;\n    }\n}\nlogical-systems {\n    LS1 {\n        interfaces {\n            ge-0/0/1 {\n                unit 0;\n            }\n        }\n        routing-options {\n            autonomous-system 64512;\n        }\n    }\n}\n`;
    const counted = countingTree(parseFixture('juniper-junos', text));
    const context: Context = { getAst: () => counted.nodes };
    const system = counted.nodes.find((n) => n.id === 'logical-systems')?.children[0];
    const interfaces = system?.children.find((n) => n.id === 'interfaces');
    const routing = system?.children.find((n) => n.id === 'routing-options');
    if (!interfaces || !routing) throw new Error('unexpected tree');
    for (const [rule, node] of [[JunosInterfaceDescription, interfaces], [JunosRpkiValidation, routing]] as const) {
      rule.check(node, context); // builds the document's parent links once
      const before = counted.reads();
      rule.check(node, context);
      expect(counted.reads() - before).toBeLessThan(40);
    }
  });
});

describe('Junos top-level statements', () => {
  test('a rule reading the top-level statements does not read the root array again', () => {
    const filler = Array.from({ length: 400 }, () => 'chassis {\n    aggregated-devices;\n}\n').join('');
    const text = `${filler}groups {\n    G1 {\n        snmp {\n            community public;\n        }\n    }\n}\n`;
    const counted = countingTree(parseFixture('juniper-junos', text));
    const context: Context = { getAst: () => counted.nodes };
    const snmp = counted.nodes.find((n) => n.id === 'groups')?.children[0]?.children[0];
    if (!snmp) throw new Error('unexpected tree');
    JunosSnmpV3Required.check(snmp, context); // builds the document's facts once
    const before = counted.reads();
    JunosSnmpV3Required.check(snmp, context);
    // One id read per top-level statement; the old copy also read each slot and each type.
    expect(counted.reads() - before).toBeLessThan(400 * 2);
  });
});

describe('VyOS', () => {
  const vyos = allVyosRules.filter((rule) => rule.selector !== undefined);
  const run = (text: string): RuleResult[] => new RuleEngine().run(parseFixture('vyos', text), allVyosRules);

  test('no rule says at: top (a statement in a virtual root is not a root)', () => {
    expect(allVyosRules.filter((rule) => rule.at !== undefined).map((rule) => rule.id)).toEqual([]);
  });

  test('top-level commands after a leading comment are judged as the body test judges them', () => {
    // The parser groups the commands in a virtual root; the rules' own test does not count them as top-level.
    for (const text of [
      '// header\nsystem host-name r1\nservice ssh\ninterfaces ethernet eth0\nfirewall name X\nnat source\n',
      'system host-name r1\nservice ssh port 22\nvpn ipsec\nhigh-availability vrrp\n',
    ]) {
      expect(run(text).map((r) => r.ruleId)).toEqual([]);
    }
  });

  test('a rule called directly on a nested node answers []', () => {
    const text = 'service {\n    dns {\n        dynamic {\n            interface pppoe0 {\n                service dyndns {\n                    host-name example.net\n                }\n            }\n        }\n    }\n}\nvrf {\n    name V {\n        system {\n            host-name x\n        }\n    }\n}\nsystem {\n    host-name r1\n}\n';
    const ast = parseFixture('vyos', text);
    const context: Context = { getAst: () => ast };
    const prefix = (id: string, sel: string): boolean => id.toLowerCase() === sel || id.toLowerCase().startsWith(`${sel} `);
    const nested = allNodes(ast).filter((node) => !isTopLevel(node, context));
    let called = 0;
    for (const node of nested) {
      for (const rule of vyos) {
        if (typeof rule.selector !== 'string' || !prefix(node.id, rule.selector.toLowerCase())) continue;
        if (rule.id === 'VYOS-SEC-001' || rule.id.startsWith('VYOS-RT-') || rule.id.startsWith('VYOS-BGP-') || rule.id.startsWith('VYOS-OSPF-')) continue;
        called++;
        expect({ id: rule.id, node: node.id, results: toRuleResults(rule.check(node, context)) }).toEqual({ id: rule.id, node: node.id, results: [] });
      }
    }
    expect(called).toBeGreaterThan(2);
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
