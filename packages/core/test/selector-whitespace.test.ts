// packages/core/test/selector-whitespace.test.ts
// Selectors compare words, not spacing: a run of spaces or tabs between the
// words of a statement or of a selector counts as one space.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '../src/engine/Runner';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors';
import { compileJsonRule } from '../src/json-rules';
import { createSandboxedExecutor } from '../src/engine/SandboxedExecutor';
import type { DeclarativeCheck } from '../src/types/DeclarativeRule';
import { getChildCommand, getChildCommands, hasChildCommand, isInterfaceDefinition } from '../src/helpers/common/helpers';
import * as vyos from '../src/helpers/vyos/helpers';
import * as cumulus from '../src/helpers/cumulus/helpers';
import * as nokia from '../src/helpers/nokia/helpers';
import * as huawei from '../src/helpers/huawei/helpers';
import * as mikrotik from '../src/helpers/mikrotik/helpers';
import type { JsonRule } from '../src/json-rules';
import type { IRule, RuleResult } from '../src/types/IRule';
import type { ConfigNode } from '../src/types/ConfigNode';

const parse = (text: string): ConfigNode[] => new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(text);

/** A rule that passes on every node its selector matches. */
const probe = (selector: string): IRule => ({
  id: 'T-SEL',
  selector,
  metadata: { level: 'warning', obu: 't', owner: 't' },
  check: (node: ConfigNode): RuleResult => ({
    passed: true,
    message: 'matched',
    ruleId: 'T-SEL',
    nodeId: node.id,
    level: 'info',
  }),
});

const run = (rule: IRule, text: string): RuleResult[] =>
  new RuleEngine().run(parse(text), [rule]).filter((r) => r.ruleId === rule.id);

const jsonRule = (rule: Partial<JsonRule> & Pick<JsonRule, 'check'>): JsonRule => ({
  id: 'T-JSON',
  selector: 'interface',
  metadata: { level: 'warning', obu: 't', owner: 't' },
  ...rule,
});

describe('selectors ignore repeated whitespace', () => {
  test('a double space between selector words matches', () => {
    const results = run(probe('snmp-server community'), 'snmp-server  community public RO\n');
    expect(results).toHaveLength(1);
    // The node id keeps the text as written (the community is masked).
    expect(results[0]?.nodeId).toStartWith('snmp-server  community ');
  });

  test('a tab, a CRLF line end and a no-break space match', () => {
    expect(run(probe('snmp-server community'), 'snmp-server\tcommunity public RO\r\n')).toHaveLength(1);
    expect(run(probe('snmp-server community'), 'snmp-server\u00a0\tcommunity public RO\n')).toHaveLength(1);
  });

  test('a selector written with a double space matches single-spaced text', () => {
    expect(run(probe('snmp-server  community'), 'snmp-server community x RO\n')).toHaveLength(1);
  });

  test('every run in the statement counts, not only the first', () => {
    expect(run(probe('ip access-list extended'), 'ip  access-list\textended ACL1\n')).toHaveLength(1);
  });

  test('prefix semantics are unchanged', () => {
    expect(run(probe('ip address'), 'ip address-pool local\n')).toHaveLength(1);
    expect(run(probe('snmp-server community'), 'snmp-server host 192.0.2.5 traps community-x\n')).toHaveLength(0);
  });

  test('JSON child selectors, locate and notUnder ignore repeated whitespace', () => {
    const ast = parse('interface Gi1\n ip address 192.0.2.1 255.255.255.0\n');
    const engine = new RuleEngine();

    // `check` states the failure condition: the child check holds, so the rule fails.
    const child = compileJsonRule(jsonRule({ check: { type: 'child_exists', selector: 'ip  address' } }));
    const childResults = engine.run(ast, [child]);
    expect(childResults).toHaveLength(1);
    expect(childResults[0]?.passed).toBe(false);
    // The other direction: a single-spaced selector on a respaced child.
    const plain = compileJsonRule(jsonRule({ check: { type: 'child_exists', selector: 'ip address' } }));
    expect(engine.run(parse('interface Gi1\n ip  address 192.0.2.1 255.255.255.0\n'), [plain])[0]?.passed).toBe(false);

    const located = compileJsonRule(
      jsonRule({ check: { type: 'child_not_exists', selector: 'description' }, locate: 'ip address' })
    );
    const locatedResults = engine.run(parse('interface Gi1\n ip  address 192.0.2.1 255.255.255.0\n'), [located]);
    expect(locatedResults).toHaveLength(1);
    expect(locatedResults[0]?.passed).toBe(false);
    expect(locatedResults[0]?.nodeId).toBe('ip  address 192.0.2.1 255.255.255.0');

    const locatedByDoubleSpace = compileJsonRule(
      jsonRule({ check: { type: 'child_not_exists', selector: 'description' }, locate: { selector: 'ip  address' } })
    );
    expect(engine.run(ast, [locatedByDoubleSpace])[0]?.nodeId).toBe('ip address 192.0.2.1 255.255.255.0');
    const locatedStringDoubleSpace = compileJsonRule(
      jsonRule({ check: { type: 'child_not_exists', selector: 'description' }, locate: 'ip  address' })
    );
    expect(engine.run(ast, [locatedStringDoubleSpace])[0]?.nodeId).toBe('ip address 192.0.2.1 255.255.255.0');

    const neighbor = (notUnder: string[]): IRule =>
      compileJsonRule(
        jsonRule({ selector: 'neighbor', notUnder, check: { type: 'contains', text: 'remote-as' } })
      );
    expect(engine.run(parse('router bgp 65000\n neighbor 192.0.2.2 remote-as 65001\n'), [neighbor(['router  bgp'])])).toHaveLength(0);
    expect(engine.run(parse('router  bgp 65000\n neighbor 192.0.2.2 remote-as 65001\n'), [neighbor(['router bgp'])])).toHaveLength(0);
    // Outside the named block the rule still judges the node.
    expect(engine.run(parse('router ospf 1\n neighbor 192.0.2.2\n'), [neighbor(['router  bgp'])])).toHaveLength(1);
  });
});

describe('declarative child checks ignore repeated whitespace', () => {
  const executor = createSandboxedExecutor();
  const passes = (check: DeclarativeCheck): boolean | undefined =>
    new RuleEngine()
      .run(parse('interface Gi1\n ip  address 192.0.2.1 255.255.255.0\n'), [
        executor.compileRule({ id: 'T-DECL', selector: 'interface', check, metadata: { level: 'warning', obu: 't', owner: 't' } }),
      ])[0]?.passed;

  test('a selector written with a double space matches a single-spaced child', () => {
    const single = (check: DeclarativeCheck): boolean | undefined =>
      new RuleEngine()
        .run(parse('interface Gi1\n ip address 192.0.2.1 255.255.255.0\n'), [
          executor.compileRule({ id: 'T-DECL', selector: 'interface', check, metadata: { level: 'warning', obu: 't', owner: 't' } }),
        ])[0]?.passed;
    expect(single({ type: 'child_exists', selector: 'ip  address' })).toBe(true);
    expect(single({ type: 'child_contains', selector: 'ip\taddress', text: '192.0.2.1' })).toBe(true);
  });

  test('child_exists, child_not_exists, child_matches and child_contains', () => {
    expect(passes({ type: 'child_exists', selector: 'ip address' })).toBe(true);
    expect(passes({ type: 'child_not_exists', selector: 'ip address' })).toBe(false);
    expect(passes({ type: 'child_matches', selector: 'ip address', pattern: '192\\.0\\.2\\.1' })).toBe(true);
    expect(passes({ type: 'child_contains', selector: 'ip address', text: '192.0.2.1' })).toBe(true);
  });
});

describe('helpers compare statements like selectors', () => {
  const block = (text: string): ConfigNode => {
    const node = parse(text).find((n) => n.type === 'section');
    if (!node) throw new Error('no section');
    return node;
  };
  const bgp = block('router bgp 65000\n bgp  router-id 192.0.2.1\n bgp\tlog-neighbor-changes\n neighbor 192.0.2.2 remote-as 65001\n');

  test('hasChildCommand, getChildCommand and getChildCommands', () => {
    expect(hasChildCommand(bgp, 'bgp router-id')).toBe(true);
    expect(hasChildCommand(bgp, 'bgp  log-neighbor-changes')).toBe(true);
    expect(getChildCommand(bgp, 'bgp router-id')?.id).toBe('bgp  router-id 192.0.2.1');
    expect(getChildCommands(bgp, 'bgp ').map((c) => c.id)).toEqual(['bgp  router-id 192.0.2.1', 'bgp\tlog-neighbor-changes']);
    // Prefix semantics and case are unchanged.
    expect(hasChildCommand(bgp, 'BGP ROUTER')).toBe(true);
    expect(hasChildCommand(bgp, 'bgp router-idx')).toBe(false);
    expect(hasChildCommand(bgp, 'bgprouter-id')).toBe(false);
  });

  test('isInterfaceDefinition reads a respaced header', () => {
    expect(isInterfaceDefinition(block('interface\tGi1\n description Uplink\n shutdown\n'))).toBe(true);
    expect(isInterfaceDefinition(block('interface  Gi1\n description Uplink\n shutdown\n'))).toBe(true);
    expect(isInterfaceDefinition(block('interface  all\n description x\n shutdown\n'))).toBe(false);
  });

  test('vendor stanza and path lookups', () => {
    const node = (id: string, children: ConfigNode[] = []): ConfigNode =>
      ({ id, type: children.length > 0 ? 'section' : 'command', params: id.split(/\s+/), rawText: id, children }) as unknown as ConfigNode;
    const tree = node('root', [node('protocols  bgp 65000', [node('neighbor 192.0.2.2')])]);
    expect(vyos.findStanzaByPrefix(tree, 'protocols bgp')?.id).toBe('protocols  bgp 65000');
    expect(vyos.findStanzasByPrefix(tree, 'protocols bgp')).toHaveLength(1);
    expect(cumulus.findStanzasByPrefix(tree, 'protocols\tbgp')).toHaveLength(1);
    expect(nokia.findStanza(tree, 'protocols bgp')?.id).toBe('protocols  bgp 65000');
    expect(nokia.findStanzas(tree, 'protocols bgp')).toHaveLength(1);
    expect(huawei.findStanza(tree, 'protocols bgp')?.id).toBe('protocols  bgp 65000');
    expect(huawei.findStanzas(tree, 'protocols bgp')).toHaveLength(1);
    // A selector-style name written with a tab or repeated spaces.
    expect(nokia.findStanza(tree, 'protocols\tbgp')?.id).toBe('protocols  bgp 65000');
    expect(huawei.findStanzas(tree, 'protocols   bgp')).toHaveLength(1);
    expect(mikrotik.findPathBlock(tree, 'protocols bgp')?.id).toBe('protocols  bgp 65000');
    expect(mikrotik.findPathBlocks(tree, 'protocols bgp')).toHaveLength(1);
    expect(mikrotik.isPathBlock(node('/ip  firewall filter'), '/ip firewall filter')).toBe(true);
    expect(mikrotik.isPathBlock(node('/ip firewall filterx'), '/ip firewall filter')).toBe(false);
  });
});
