// packages/rules-default/test/nokia-scope.test.ts
//
// The Nokia SR OS whole-configuration rules run once per document
// (`scope: 'config'`), and the indexes they read are document facts. Results
// must equal those of the same rules called on every node.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument, NokiaSROSSchema, RuleEngine, SchemaAwareParser, toRuleResults } from '@sentriflow/core';
import type { ConfigNode, Context, IRule } from '@sentriflow/core';
import { RULE_EXAMPLES } from '../examples';
import { allNokiaRules } from '../src/nokia/sros-rules';

const FIXTURES = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures', 'nokia-sros');

const familyIds = new Set(allNokiaRules.map((rule) => rule.id));
const configScope = allNokiaRules.filter((rule) => rule.scope === 'config');

/** The same rule as it ran before it had a scope: on every node. */
const everyNode = (rule: IRule): IRule => {
  const { scope: _scope, anchor: _anchor, ...rest } = rule;
  return rest;
};

const parse = (text: string, source?: 'snippet'): ConfigNode[] =>
  new SchemaAwareParser({ vendor: NokiaSROSSchema, ...(source ? { source } : {}) }).parse(text);

const inputs: { name: string; text: string }[] = readdirSync(FIXTURES)
  .sort()
  .map((file) => ({ name: file, text: readFileSync(join(FIXTURES, file), 'utf8') }));
for (const [id, example] of Object.entries(RULE_EXAMPLES)) {
  if (!familyIds.has(id) || example.vendor !== 'nokia') continue;
  inputs.push({ name: `${id} fail`, text: example.fail });
  inputs.push({ name: `${id} pass`, text: example.pass });
}
// Documents with an unusual first statement.
inputs.push({ name: 'empty', text: '' });
inputs.push({ name: 'comments only', text: '# one\n# two\n' });
inputs.push({ name: 'comment first', text: '# banner\nconfigure\n    system\n        name "PE1"\n    exit\nexit all\n' });
inputs.push({ name: 'indented global lines', text: '    system\n        name "PE1"\n    exit\n' });
inputs.push({
  name: 'vprn bgp without router-id',
  text: 'configure\n    router Base\n        router-id 192.0.2.1\n    exit\n    service\n        vprn 1 customer 1 create\n            bgp\n                no shutdown\n            exit\n        exit\n    exit\nexit all\n',
});
inputs.push({ name: 'secret first', text: 'configure system security snmp community "public" hash2 access-permissions r\n' });

const runAll = (roots: ConfigNode[], rules: IRule[]) => new RuleEngine().run(roots, rules);

const largest = (): string => {
  const files = readdirSync(FIXTURES).map((file) => join(FIXTURES, file));
  return files.sort((a, b) => readFileSync(b).length - readFileSync(a).length)[0]!;
};

const allNodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((n) => [n, ...allNodes(n.children)]);

describe('Nokia SR OS whole-configuration rules', () => {
  test('every selector-less Nokia rule has a config scope', () => {
    expect(configScope.map((rule) => rule.id)).toEqual(['NOKIA-SYS-003', 'NOKIA-SEC-003']);
    const unscoped = allNokiaRules.filter((rule) => !rule.selector && !rule.selectors?.length && rule.scope !== 'config');
    expect(unscoped.map((rule) => rule.id)).toEqual([]);
  });

  test('config-scope rules answer the same when called on every node', () => {
    expect(inputs.length).toBeGreaterThan(50);
    for (const { name, text } of inputs) {
      expect(runAll(parse(text), allNokiaRules), name).toEqual(runAll(parse(text), allNokiaRules.map(everyNode)));
    }
    for (const [name, text] of [
      ['snippet', 'configure system name "PE1"\n'],
      ['snippet block', 'system\n    security\n        user "a" password "x"\n'],
    ] as const) {
      expect(runAll(parse(text, 'snippet'), allNokiaRules), name).toEqual(runAll(parse(text, 'snippet'), allNokiaRules.map(everyNode)));
    }
  });

  test('each fact is computed once per document', () => {
    const seen = new Set<string>();
    for (const { name, text } of inputs) {
      const roots = parse(text);
      runAll(roots, allNokiaRules);
      for (const [fact, n] of ConfigDocument.of(roots).computedFacts()) {
        if (!fact.startsWith('nokia-sros/')) continue;
        seen.add(fact);
        expect(n, `${name} ${fact}`).toBe(1);
      }
    }
    expect([...seen].sort()).toEqual([
      'nokia-sros/base-routers',
      'nokia-sros/security-blocks',
      'nokia-sros/snmp-state',
      'nokia-sros/system-blocks',
      'nokia-sros/system-security',
      'nokia-sros/tree',
    ]);
  });

  test('a check called without the engine still works', () => {
    // A config-scope rule answers at its anchor as the engine does, and nowhere else.
    const roots = parse(readFileSync(largest(), 'utf8'));
    const bare: Context = { getAst: () => roots };
    const anchor = ConfigDocument.of(roots).firstStatement()!;
    for (const id of ['NOKIA-SYS-003', 'NOKIA-SEC-003']) {
      const rule = allNokiaRules.find((r) => r.id === id)!;
      const viaEngine = runAll(roots, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      expect(toRuleResults(rule.check(anchor, bare)), id).toEqual(viaEngine);
      for (const node of allNodes(roots).filter((n) => n !== anchor)) {
        expect(toRuleResults(rule.check(node, bare)), `${id} at ${node.id}`).toEqual([]);
      }
    }
    // Rules that read the indent tree, the SNMP state and the security blocks through a bare context.
    for (const id of ['NOKIA-MGMT-002', 'NOKIA-MGMT-003', 'NOKIA-SEC-001', 'NOKIA-SYS-001']) {
      const rule = allNokiaRules.find((r) => r.id === id)!;
      const exampleRoots = parse(RULE_EXAMPLES[id]?.fail ?? readFileSync(largest(), 'utf8'));
      const exampleBare: Context = { getAst: () => exampleRoots };
      const viaEngine = runAll(exampleRoots, [rule]);
      expect(viaEngine.length, id).toBeGreaterThan(0);
      const selector = rule.selector!;
      const direct = allNodes(exampleRoots)
        .filter((n) => n.id.toLowerCase().startsWith(selector))
        .flatMap((n) => toRuleResults(rule.check(n, exampleBare)));
      expect(direct, id).toEqual(viaEngine);
    }
  });
});
