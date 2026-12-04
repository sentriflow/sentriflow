// packages/core/test/nxos-flat-statements.test.ts
//
// NX-OS one-line statements that the schema lists as block starters (so that
// they end the blocks before them) must not take the lines after them as
// children when nothing is indented: pasted snippets and other flattened text.
// `vlan` and `role name` blocks have a body, and in flattened text they hold
// only the commands of that body.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoNXOSSchema } from '../src/parser/vendors/cisco-nxos';
import type { ConfigNode } from '../src/types/ConfigNode';

interface Shape {
  id: string;
  children?: Shape[];
}

/** Top-level statements with their children, virtual_root runs unwrapped and comments dropped. */
const shape = (nodes: readonly ConfigNode[]): Shape[] => {
  const out: Shape[] = [];
  for (const node of nodes) {
    if (node.type === 'comment') continue;
    if (node.type === 'virtual_root') {
      out.push(...shape(node.children));
      continue;
    }
    const children = shape(node.children);
    out.push(children.length > 0 ? { id: node.id, children } : { id: node.id });
  }
  return out;
};

const parse = (text: string): Shape[] => shape(new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(text));

const ONE_LINERS = [
  'feature lldp',
  'install feature-set fex',
  'snmp-server user admin network-admin auth sha 0x0123abcd priv aes-128 0x0123abcd localizedkey',
  'ip prefix-list PL-LOOPBACKS seq 10 permit 192.168.255.0/24 le 32',
  'ipv6 prefix-list PL6 seq 5 permit 2001:db8::/32 le 64',
];

describe('NX-OS one-line statements in flattened text', () => {
  for (const line of ONE_LINERS) {
    test(`${line.split(' ').slice(0, 2).join(' ')}: the next lines are top-level`, () => {
      const text = `hostname leaf1\n${line}\nno cdp enable\nssh login-attempts 3\n`;
      expect(parse(text)).toEqual([
        { id: 'hostname leaf1' },
        { id: line },
        { id: 'no cdp enable' },
        { id: 'ssh login-attempts 3' },
      ]);
    });

    test(`${line.split(' ').slice(0, 2).join(' ')}: across a blank or "!" line`, () => {
      const text = `${line}\n\n!\nlogin block-for 120 attempts 3 within 60\n`;
      expect(parse(text)).toEqual([{ id: line }, { id: 'login block-for 120 attempts 3 within 60' }]);
    });

    test(`${line.split(' ').slice(0, 2).join(' ')}: still ends the block before it`, () => {
      const text = `interface Ethernet1/1\ndescription uplink\n${line}\nno cdp enable\n`;
      expect(parse(text)).toEqual([
        { id: 'interface Ethernet1/1', children: [{ id: 'description uplink' }] },
        { id: line },
        { id: 'no cdp enable' },
      ]);
    });

    test(`${line.split(' ').slice(0, 2).join(' ')}: a section, as in indented text`, () => {
      const [node] = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(`${line}\nno cdp enable\n`);
      expect(node?.type).toBe('section');
      expect(node?.children).toEqual([]);
    });
  }

  test('consecutive one-line statements are siblings', () => {
    expect(parse('feature ssh\nfeature nxapi\ninstall feature-set fex\nnxapi http port 80\n')).toEqual([
      { id: 'feature ssh' },
      { id: 'feature nxapi' },
      { id: 'install feature-set fex' },
      { id: 'nxapi http port 80' },
    ]);
  });
});

describe('NX-OS one-line statements in indented text', () => {
  for (const line of ONE_LINERS) {
    test(`${line.split(' ').slice(0, 2).join(' ')}: the next lines are top-level`, () => {
      const text = `${line}\nno cdp enable\ninterface Ethernet1/1\n  description uplink\nssh login-attempts 3\n`;
      expect(parse(text)).toEqual([
        { id: line },
        { id: 'no cdp enable' },
        { id: 'interface Ethernet1/1', children: [{ id: 'description uplink' }] },
        { id: 'ssh login-attempts 3' },
      ]);
    });
  }
});

describe('NX-OS vlan and role blocks', () => {
  test('flattened vlan: its own commands, then top-level lines', () => {
    const text = 'vlan 10\nname USERS\nstate active\nno shutdown\nvn-segment 10010\nno cdp enable\nssh login-attempts 3\n';
    expect(parse(text)).toEqual([
      {
        id: 'vlan 10',
        children: [{ id: 'name USERS' }, { id: 'state active' }, { id: 'no shutdown' }, { id: 'vn-segment 10010' }],
      },
      { id: 'no cdp enable' },
      { id: 'ssh login-attempts 3' },
    ]);
  });

  test('flattened vlan list without a body, across a "!" line', () => {
    const text = 'vlan 1,10-20\n!\nspanning-tree vlan 1-20 priority 4096\nvlan 30\nmode fabricpath\nprivate-vlan primary\n';
    expect(parse(text)).toEqual([
      { id: 'vlan 1,10-20' },
      { id: 'spanning-tree vlan 1-20 priority 4096' },
      { id: 'vlan 30', children: [{ id: 'mode fabricpath' }, { id: 'private-vlan primary' }] },
    ]);
  });

  test('indented vlan: indented children; an unindented line after a childless vlan is top-level', () => {
    const text = 'vlan 1,10\nspanning-tree vlan 1-20 priority 4096\nvlan 10\n  name USERS\nno cdp enable\n';
    expect(parse(text)).toEqual([
      { id: 'vlan 1,10' },
      { id: 'spanning-tree vlan 1-20 priority 4096' },
      { id: 'vlan 10', children: [{ id: 'name USERS' }] },
      { id: 'no cdp enable' },
    ]);
  });

  test('flattened aaa group server: its server, use-vrf, source-interface and deadtime, then top-level lines', () => {
    const text =
      'aaa group server tacacs+ T\nserver 192.0.2.10\nuse-vrf management\nsource-interface mgmt0\ndeadtime 5\n' +
      'aaa group server radius R\nserver 192.0.2.11\n' +
      'aaa authentication login default group T none\naaa accounting default group T\nno cdp enable\n';
    expect(parse(text)).toEqual([
      {
        id: 'aaa group server tacacs+ T',
        children: [
          { id: 'server 192.0.2.10' },
          { id: 'use-vrf management' },
          { id: 'source-interface mgmt0' },
          { id: 'deadtime 5' },
        ],
      },
      { id: 'aaa group server radius R', children: [{ id: 'server 192.0.2.11' }] },
      { id: 'aaa authentication login default group T none' },
      { id: 'aaa accounting default group T' },
      { id: 'no cdp enable' },
    ]);
  });

  test('indented aaa group server: indented children, then top-level lines', () => {
    const text = 'aaa group server tacacs+ T\n  server 192.0.2.10\naaa authentication login default group T\n';
    expect(parse(text)).toEqual([
      { id: 'aaa group server tacacs+ T', children: [{ id: 'server 192.0.2.10' }] },
      { id: 'aaa authentication login default group T' },
    ]);
  });

  test('flattened role: its rules and description, then top-level lines', () => {
    const text =
      'role name OPS\ndescription Operators\nrule 2 deny command reload\nrule 1 permit read\nssh login-attempts 3\nno cdp enable\n';
    expect(parse(text)).toEqual([
      {
        id: 'role name OPS',
        children: [{ id: 'description Operators' }, { id: 'rule 2 deny command reload' }, { id: 'rule 1 permit read' }],
      },
      { id: 'ssh login-attempts 3' },
      { id: 'no cdp enable' },
    ]);
  });

  // The policy sub-modes of a role (`interface|vlan|vrf policy deny`) and their `permit` lines stay in the role
  for (const [mode, permit] of [
    ['interface policy deny', 'permit interface Ethernet1/1'],
    ['vlan policy deny', 'permit vlan 10'],
    ['vrf policy deny', 'permit vrf blue'],
  ] as const) {
    test(`flattened role with "${mode}": the lines after it are top-level`, () => {
      const text = `role name R\nrule 1 permit read\n${mode}\n${permit}\nno cdp enable\nssh login-attempts 3\n`;
      const [role, ...rest] = parse(text);
      const inRole = (role?.children ?? []).flatMap((c) => [c.id, ...(c.children ?? []).map((g) => g.id)]);
      expect(role?.id).toBe('role name R');
      expect(inRole).toEqual(['rule 1 permit read', mode, permit]);
      expect(rest).toEqual([{ id: 'no cdp enable' }, { id: 'ssh login-attempts 3' }]);
    });
  }

  for (const line of ['no interface policy deny', 'no vrf policy deny']) {
    test(`flattened role with "${line}": it stays in the role`, () => {
      const text = `role name R\nrule 1 permit read\n${line}\nno cdp enable\n`;
      expect(parse(text)).toEqual([
        { id: 'role name R', children: [{ id: 'rule 1 permit read' }, { id: line }] },
        { id: 'no cdp enable' },
      ]);
    });
  }

  test('flattened role with every policy sub-mode, then a rule and top-level lines', () => {
    const text =
      'role name R\ninterface policy deny\npermit interface Ethernet1/1\nvrf policy deny\npermit vrf blue\n' +
      'vlan policy deny\npermit vlan 10\nrule 1 permit read\nno cdp enable\n';
    expect(parse(text)).toEqual([
      {
        id: 'role name R',
        children: [
          { id: 'interface policy deny', children: [{ id: 'permit interface Ethernet1/1' }] },
          { id: 'vrf policy deny', children: [{ id: 'permit vrf blue' }] },
          { id: 'vlan policy deny' },
          { id: 'permit vlan 10' },
          { id: 'rule 1 permit read' },
        ],
      },
      { id: 'no cdp enable' },
    ]);
  });

  test('indented role with policy sub-modes parses as before', () => {
    const text =
      'role name R\n  rule 1 permit read\n  interface policy deny\n    permit interface Ethernet1/1\n' +
      '  vlan policy deny\n    permit vlan 10\n  vrf policy deny\n    permit vrf blue\nno cdp enable\n';
    type Typed = [string, string, number | undefined, Typed[]];
    const typed = (nodes: readonly ConfigNode[]): Typed[] =>
      nodes.map((n) => [n.type, n.id, n.blockDepth, typed(n.children)]);
    const ast = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(text);
    expect(typed(ast)).toEqual([
      ['section', 'role name R', 0, [
        ['command', 'rule 1 permit read', undefined, []],
        ['section', 'interface policy deny', 1, [['command', 'permit interface Ethernet1/1', undefined, []]]],
        ['command', 'vlan policy deny', undefined, [['command', 'permit vlan 10', undefined, []]]],
        ['section', 'vrf policy deny', 1, [['command', 'permit vrf blue', undefined, []]]],
      ]],
      ['virtual_root', 'virtual_root_line_8', undefined, [['command', 'no cdp enable', undefined, []]]],
    ]);
  });

  test('indented role: indented children, then top-level lines', () => {
    const text = 'role name OPS\n  rule 1 permit read\nssh login-attempts 3\n';
    expect(parse(text)).toEqual([
      { id: 'role name OPS', children: [{ id: 'rule 1 permit read' }] },
      { id: 'ssh login-attempts 3' },
    ]);
  });
});

describe('NX-OS line console and line vty blocks', () => {
  test('flattened line console and line vty after an interface: their own commands, then top-level lines', () => {
    const text =
      'interface mgmt0\nvrf member management\nip address 192.0.2.5/24\n' +
      'line console\nexec-timeout 15\nspeed 9600\nline vty\nexec-timeout 10\nsession-limit 5\naccess-class VTY in\n' +
      'ipv6 access-class VTY6 in\nabsolute-timeout 60\nlogout-warning 20\nno ip access-class OLD in\nip route 0.0.0.0/0 192.0.2.1\n';
    expect(parse(text)).toEqual([
      { id: 'interface mgmt0', children: [{ id: 'vrf member management' }, { id: 'ip address 192.0.2.5/24' }] },
      { id: 'line console', children: [{ id: 'exec-timeout 15' }, { id: 'speed 9600' }] },
      {
        id: 'line vty',
        children: [
          { id: 'exec-timeout 10' },
          { id: 'session-limit 5' },
          { id: 'access-class VTY in' },
          { id: 'ipv6 access-class VTY6 in' },
          { id: 'absolute-timeout 60' },
          { id: 'logout-warning 20' },
          { id: 'no ip access-class OLD in' },
        ],
      },
      { id: 'ip route 0.0.0.0/0 192.0.2.1' },
    ]);
  });

  test('the IOS-style forms with a line range are the same blocks', () => {
    expect(parse('line vty 0 4\nexec-timeout 10\nip route 0.0.0.0/0 192.0.2.1\n')).toEqual([
      { id: 'line vty 0 4', children: [{ id: 'exec-timeout 10' }] },
      { id: 'ip route 0.0.0.0/0 192.0.2.1' },
    ]);
  });

  test('indented: indented children; an unindented line after a childless line block is top-level', () => {
    const text = 'line console\n  exec-timeout 0\nline vty\nip route 0.0.0.0/0 192.0.2.1\n';
    expect(parse(text)).toEqual([
      { id: 'line console', children: [{ id: 'exec-timeout 0' }] },
      { id: 'line vty' },
      { id: 'ip route 0.0.0.0/0 192.0.2.1' },
    ]);
  });

  test('a childless line console is a section, as in indented text', () => {
    const ast = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse('line console\nline vty\n');
    const types = ast.flatMap((n) => (n.type === 'virtual_root' ? n.children : [n])).map((n) => [n.type, n.id]);
    expect(types).toEqual([
      ['section', 'line console'],
      ['section', 'line vty'],
    ]);
  });
});
