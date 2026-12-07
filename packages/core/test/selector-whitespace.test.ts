// packages/core/test/selector-whitespace.test.ts
// Selectors compare words, not spacing: a run of spaces or tabs between the
// words of a statement or of a selector counts as one space.

import { describe, expect, test } from 'bun:test';
import { lexLine } from '../src';
import { RuleEngine } from '../src/engine/Runner';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors';
import { compileJsonRule } from '../src/json-rules';
import { createSandboxedExecutor } from '../src/engine/SandboxedExecutor';
import type { DeclarativeCheck } from '../src/types/DeclarativeRule';
import { getChildCommand, getChildCommands, hasChildCommand, isInterfaceDefinition } from '../src/helpers/common/helpers';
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
    // The parser collapses the run in the node id (the community is masked).
    expect(results[0]?.nodeId).toStartWith('snmp-server community ');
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
    expect(run(probe('ip  access-list\textended'), 'ip access-list extended ACL1\n')).toHaveLength(1);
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
    expect(locatedResults[0]?.nodeId).toBe('ip address 192.0.2.1 255.255.255.0');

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

describe('nodes built outside the parser are compared like parsed ones', () => {
  // An AST handed to the engine by other code keeps its ids as given.
  const node = (id: string, children: ConfigNode[] = []): ConfigNode => ({
    id,
    type: children.length > 0 ? 'section' : 'command',
    rawText: id,
    params: id.split(/\s+/),
    words: lexLine(id).words,
    children,
    source: 'base',
    loc: { startLine: 0, endLine: 0 },
    indent: 0,
  });
  const ast = [node('interface\tGi1', [node('ip  address 192.0.2.1 255.255.255.0')])];

  test('rule selectors, JSON child checks and locate', () => {
    const engine = new RuleEngine();
    expect(engine.run(ast, [probe('interface Gi1')])).toHaveLength(1);
    const child = compileJsonRule(jsonRule({ check: { type: 'child_exists', selector: 'ip address' } }));
    expect(engine.run(ast, [child])[0]?.passed).toBe(false);
    const located = compileJsonRule(
      jsonRule({ check: { type: 'child_not_exists', selector: 'description' }, locate: 'ip address' })
    );
    expect(engine.run(ast, [located])[0]?.nodeId).toBe('ip  address 192.0.2.1 255.255.255.0');
  });

  test('notUnder reads the enclosing block id by words', () => {
    const bgp = [node('router  bgp 65000', [node('neighbor 192.0.2.2 remote-as 65001')])];
    const neighbor = compileJsonRule(
      jsonRule({ selector: 'neighbor', notUnder: ['router bgp'], check: { type: 'contains', text: 'remote-as' } })
    );
    expect(new RuleEngine().run(bgp, [neighbor])).toHaveLength(0);
    const ospf = [node('router\tospf 1', [node('neighbor 192.0.2.2 remote-as 65001')])];
    expect(new RuleEngine().run(ospf, [neighbor])).toHaveLength(1);
  });

  test('declarative child checks', () => {
    const rule = createSandboxedExecutor().compileRule({
      id: 'T-DECL',
      selector: 'interface',
      check: { type: 'child_exists', selector: 'ip address' },
      metadata: { level: 'warning', obu: 't', owner: 't' },
    });
    expect(new RuleEngine().run(ast, [rule])[0]?.passed).toBe(true);
  });
});

describe('helpers read respaced statements through the parsed ids', () => {
  const block = (text: string): ConfigNode => {
    const node = parse(text).find((n) => n.type === 'section');
    if (!node) throw new Error('no section');
    return node;
  };
  const bgp = block('router bgp 65000\n bgp  router-id 192.0.2.1\n bgp\tlog-neighbor-changes\n neighbor 192.0.2.2 remote-as 65001\n');

  test('hasChildCommand, getChildCommand and getChildCommands', () => {
    expect(hasChildCommand(bgp, 'bgp router-id')).toBe(true);
    expect(hasChildCommand(bgp, 'bgp log-neighbor-changes')).toBe(true);
    expect(getChildCommand(bgp, 'bgp router-id')?.id).toBe('bgp router-id 192.0.2.1');
    expect(getChildCommand(bgp, 'bgp router-id')?.rawText).toContain('bgp  router-id 192.0.2.1');
    expect(getChildCommands(bgp, 'bgp ').map((c) => c.id)).toEqual(['bgp router-id 192.0.2.1', 'bgp log-neighbor-changes']);
    expect(hasChildCommand(bgp, 'BGP ROUTER')).toBe(true);
    expect(hasChildCommand(bgp, 'bgp router-idx')).toBe(false);
  });

  test('a child without an id is skipped, not an error', () => {
    const odd = { ...bgp, children: [{ ...bgp, id: null as unknown as string, children: [] }, ...bgp.children] };
    expect(hasChildCommand(odd, 'bgp router-id')).toBe(true);
    expect(getChildCommand(odd, 'neighbor')?.id).toBe('neighbor 192.0.2.2 remote-as 65001');
    expect(getChildCommands(odd, 'x')).toEqual([]);
  });

  test('isInterfaceDefinition reads a respaced header', () => {
    expect(isInterfaceDefinition(block('interface\tGi1\n description Uplink\n shutdown\n'))).toBe(true);
    expect(isInterfaceDefinition(block('interface  Gi1\n description Uplink\n shutdown\n'))).toBe(true);
    expect(isInterfaceDefinition(block('interface  all\n description x\n shutdown\n'))).toBe(false);
  });
});
