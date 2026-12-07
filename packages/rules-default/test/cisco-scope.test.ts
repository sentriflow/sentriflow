// packages/rules-default/test/cisco-scope.test.ts
//
// The Cisco IOS and NX-OS whole-configuration rules run once per document
// (`scope: 'config'`), and the indexes they read are document facts. Results
// must equal those of the same rules called on every node.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CiscoIOSSchema,
  CiscoNXOSSchema,
  ConfigDocument,
  RuleEngine,
  SchemaAwareParser,
  toRuleResults,
} from '@sentriflow/core';
import type { ConfigNode, Context, IRule } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample, type ExampleVendor } from '../examples';
import { allCiscoRules } from '../src/cisco/ios-rules';
import { allNxosRules } from '../src/cisco/nxos-rules';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

const familyRules: IRule[] = [...new Map([...allCiscoRules, ...allNxosRules].map((rule) => [rule.id, rule])).values()];
const familyIds = new Set(familyRules.map((rule) => rule.id));
const configScope = familyRules.filter((rule) => rule.scope === 'config');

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
for (const [dir, vendor] of [['cisco-ios', 'cisco'], ['cisco-nxos', 'nxos']] as const) {
  for (const file of readdirSync(join(FIXTURES, dir)).sort()) {
    inputs.push({ name: `${dir}/${file}`, vendor, text: readFileSync(join(FIXTURES, dir, file), 'utf8') });
  }
}
for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
  if (!familyIds.has(id) || (example.vendor !== 'cisco' && example.vendor !== 'nxos')) continue;
  inputs.push({ name: `${id} fail`, vendor: example.vendor, text: example.fail });
  inputs.push({ name: `${id} pass`, vendor: example.vendor, text: example.pass });
}
// Documents with an unusual first statement.
for (const vendor of ['cisco', 'nxos'] as const) {
  inputs.push({ name: `${vendor} empty`, vendor, text: '' });
  inputs.push({ name: `${vendor} comments only`, vendor, text: '! one\n! two\n' });
  inputs.push({ name: `${vendor} comment first`, vendor, text: '! banner\nhostname r1\nno ip source-route\nip ssh version 2\n' });
  inputs.push({ name: `${vendor} commands first`, vendor, text: 'no ip source-route\nssh login-attempts 3\nhostname r1\ninterface Ethernet1/1\n  shutdown\n' });
  inputs.push({ name: `${vendor} indented global lines`, vendor, text: '  hostname r1\n  no cdp run\n  username admin password Example-Key-1\n' });
}

const parseSnippet = (vendor: 'cisco' | 'nxos', text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: vendor === 'cisco' ? CiscoIOSSchema : CiscoNXOSSchema, source: 'snippet' }).parse(text);

const runAll = (roots: ConfigNode[], rules: IRule[]) => new RuleEngine().run(roots, rules);

const largest = (dir: string): string => {
  const files = readdirSync(join(FIXTURES, dir)).map((file) => join(FIXTURES, dir, file));
  return files.sort((a, b) => readFileSync(b).length - readFileSync(a).length)[0]!;
};

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((n) => [n, ...allNodes(n.children)]);

describe('Cisco whole-configuration rules', () => {
  test('every selector-less Cisco rule has a config scope', () => {
    expect(configScope.length).toBeGreaterThanOrEqual(35);
    const unscoped = familyRules.filter((rule) => !rule.selector && !(rule.selectors?.length) && rule.scope !== 'config');
    expect(unscoped.map((rule) => rule.id)).toEqual(['NET-IP-001'].filter((id) => familyIds.has(id)));
  });

  test('config-scope rules answer the same when called on every node', () => {
    expect(inputs.length).toBeGreaterThan(100);
    for (const { name, vendor, text } of inputs) {
      expect(runAll(parseExample(vendor, text), familyRules), name).toEqual(
        runAll(parseExample(vendor, text), familyRules.map(everyNode))
      );
    }
    for (const vendor of ['cisco', 'nxos'] as const) {
      const text = 'hostname r1\nno ip source-route\nssh login-attempts 3\n';
      expect(runAll(parseSnippet(vendor, text), familyRules), `${vendor} snippet`).toEqual(
        runAll(parseSnippet(vendor, text), familyRules.map(everyNode))
      );
    }
  });

  test('each fact is computed once per document', () => {
    for (const [dir, vendor, facts] of [
      ['cisco-ios', 'cisco', ['cisco-ios/ospf', 'cisco-ios/global-statements', 'cisco-ios/symbols']],
      ['cisco-nxos', 'nxos', ['cisco-nxos/index', 'cisco-ios/global-statements']],
    ] as const) {
      const roots = parseExample(vendor, readFileSync(largest(dir), 'utf8'));
      runAll(roots, familyRules);
      const counts = ConfigDocument.of(roots).computedFacts();
      for (const fact of facts) expect(counts.get(fact), `${dir} ${fact}`).toBe(1);
      for (const [name, n] of counts) if (name.startsWith('cisco-')) expect(n, `${dir} ${name}`).toBe(1);
    }
  });

  test('the reference rules build the symbol table once per document', () => {
    const roots = parseExample('cisco', readFileSync(largest('cisco-ios'), 'utf8'));
    const reference = familyRules.filter((rule) => rule.id.startsWith('CISCO-REF-'));
    expect(reference).toHaveLength(5);
    runAll(roots, reference);
    expect(ConfigDocument.of(roots).computedFacts().get('cisco-ios/symbols')).toBe(1);
  });

  test('a check called without the engine still works', () => {
    // A config-scope rule answers at its anchor as the engine does, and nowhere else.
    const roots = parseExample('nxos', readFileSync(largest('cisco-nxos'), 'utf8'));
    const bare: Context = { getAst: () => roots };
    const anchor = ConfigDocument.of(roots).firstStatement()!;
    for (const id of ['NXOS-AAA-001', 'NXOS-NTP-001', 'CISCO-SEC-002']) {
      const rule = familyRules.find((r) => r.id === id)!;
      const viaEngine = runAll(roots, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      expect(toRuleResults(rule.check(anchor, bare)), id).toEqual(viaEngine);
      for (const node of allNodes(roots).filter((n) => n !== anchor)) {
        expect(toRuleResults(rule.check(node, bare)), `${id} at ${node.id}`).toEqual([]);
      }
    }
    // Rules that read the global-statements and OSPF facts through a bare context.
    const iosRoots = parseExample('cisco', readFileSync(largest('cisco-ios'), 'utf8'));
    const iosBare: Context = { getAst: () => iosRoots };
    for (const id of ['NET-SVC-005', 'NET-SVC-006', 'CISCO-CTRL-002']) {
      const rule = familyRules.find((r) => r.id === id)!;
      const viaEngine = runAll(iosRoots, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      const selector = rule.selector!;
      const direct = allNodes(iosRoots)
        .filter((n) => n.id.toLowerCase().startsWith(selector))
        .flatMap((n) => toRuleResults(rule.check(n, iosBare)));
      expect(direct, id).toEqual(viaEngine);
    }
  });
});
