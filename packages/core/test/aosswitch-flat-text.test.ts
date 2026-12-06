// packages/core/test/aosswitch-flat-text.test.ts
//
// AOS-Switch prints an indented body only for contexts such as `vlan`,
// `interface`, `oobm`, `router ospf` and named ACLs. In flattened text
// (nothing indented) a global statement that the schema lists as a block
// starter (`ip ssh`, `password manager`, `snmp-server ...`) used to take the
// unindented lines after it as its body, so rules reading top-level
// statements missed lines such as `no ip ssh`. These statements have no body
// (BlockStarterDef.body), and statements that exist only in the global
// configuration context (ArubaAOSSwitchSchema.topLevelStatements) end a
// `vlan` or `interface` block that has no indented body.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { ArubaAOSSwitchSchema } from '../src/parser/vendors/aruba-aosswitch';
import type { ConfigNode } from '../src/types/ConfigNode';

const parse = (text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: ArubaAOSSwitchSchema }).parse(text);

/** Top-level nodes, with the children of virtual_root nodes in their place. */
const topNodes = (ast: readonly ConfigNode[]): ConfigNode[] =>
  ast.flatMap((node) => (node.type === 'virtual_root' ? topNodes(node.children) : [node]));

const topIds = (ast: readonly ConfigNode[]): string[] => topNodes(ast).map((node) => node.id);

const top = (ast: readonly ConfigNode[], id: string): ConfigNode => {
  const node = topNodes(ast).find((n) => n.id === id);
  if (!node) throw new Error(`no top-level node "${id}"`);
  return node;
};

/** The P3 outline: one line per node, two spaces per level, virtual_root unwrapped. */
const outline = (ast: readonly ConfigNode[]): string => {
  const out: string[] = [];
  const walk = (nodes: readonly ConfigNode[], depth: number): void => {
    for (const n of nodes) {
      if (n.type !== 'virtual_root') out.push(`${'  '.repeat(depth)}${n.id}`);
      walk(n.children, n.type === 'virtual_root' ? depth : depth + 1);
    }
  };
  walk(ast, 0);
  return out.join('\n');
};

// Each line as the AOS-S 16.11 Management and Configuration Guide or Access
// Security Guide documents it (documentation addresses in place of theirs).
// Bare `spanning-tree` was not a block starter before either.
const OPENERS = [
  'ip ssh',
  'password manager',
  'password operator user-name "ops" plaintext Example-Key-1',
  'console inactivity-timer 5',
  'snmp-server community "public" unrestricted',
  'radius-server host 192.0.2.10',
  'tacacs-server host 192.0.2.11',
  'ip route 198.51.100.0 255.255.255.0 tunnel aruba-vpn',
  'ip routing',
  'trunk 23-24 trk1 lacp',
  'spanning-tree',
  'logging 192.0.2.20',
  'timesync sntp',
  'sntp unicast',
  'aaa authentication login privilege-mode',
  'aaa port-access authenticator 1',
  'telnet-server listen data',
  'igmp lookup-mode ip',
  'lldp run',
  'spanning-tree 1 point-to-point-mac false root-guard loop-guard tcn-guard bpdu-filter',
  'sntp server priority 1 192.0.2.30',
  'dhcp-snooping',
];

describe('AOS-Switch flat text', () => {
  test.each(OPENERS)('%s does not take the unindented lines after it', (opener) => {
    const ast = parse(`hostname "SW1"\n${opener}\nno ip ssh\nno web-management\n`);
    expect(topIds(ast)).toEqual(['hostname "SW1"', opener, 'no ip ssh', 'no web-management']);
    expect(top(ast, opener).children).toEqual([]);
  });

  test('the review repro keeps the marker and the statements at the top level', () => {
    const ast = parse('hostname "SW1"\nip ssh\nmodule 1 type j9728a\nno ip ssh\nno web-management\n');
    expect(topIds(ast)).toEqual([
      'hostname "SW1"',
      'ip ssh',
      'module 1 type j9728a',
      'no ip ssh',
      'no web-management',
    ]);
  });

  test.each(['interface 2', 'vlan 2'])(
    'a body-less %s among indented ones does not take global statements',
    (opener) => {
      const ast = parse(
        'interface 1\n   name "uplink"\n   exit\n' +
          'vlan 1\n   name "DEFAULT_VLAN"\n   untagged 1-24\n   exit\n' +
          `${opener}\nno ip ssh\nno web-management\n`
      );
      const ids = topIds(ast);
      expect(ids).toContain('no ip ssh');
      expect(ids).toContain('no web-management');
      expect(ids.slice(-3)).toEqual([opener, 'no ip ssh', 'no web-management']);
      expect(top(ast, opener).children).toEqual([]);
    }
  );

  test('flat vlan context lines stay in the vlan', () => {
    const ast = parse(
      'vlan 10\nname "USERS"\nuntagged 1-4\ntagged 49\nip address 192.0.2.1 255.255.255.0\nexit\nno ip ssh\n'
    );
    expect(top(ast, 'vlan 10').children.map((c) => c.id)).toEqual([
      'name "USERS"',
      'untagged 1-4',
      'tagged 49',
      'ip address 192.0.2.1 255.255.255.0',
    ]);
    expect(topIds(ast)).toContain('no ip ssh');
  });

  test('ntp ipv6-multicast, a VLAN context command, stays in a flat vlan', () => {
    const ast = parse('vlan 10\nname "USERS"\nntp ipv6-multicast\nntp server 192.0.2.30\n');
    expect(top(ast, 'vlan 10').children.map((c) => c.id)).toEqual(['name "USERS"', 'ntp ipv6-multicast']);
    expect(topIds(ast)).toEqual(['vlan 10', 'ntp server 192.0.2.30']);
  });

  test('a global statement ends a flat vlan that has no exit', () => {
    const ast = parse('vlan 10\nname "USERS"\nno ip ssh\n');
    expect(top(ast, 'vlan 10').children.map((c) => c.id)).toEqual(['name "USERS"']);
    expect(topIds(ast)).toEqual(['vlan 10', 'no ip ssh']);
  });

  test('a hash the switch prints on an indented line stays under its statement', () => {
    const hash = '"0000000000000000000000000000000000000000"';
    const ast = parse(
      `hostname "SW1"\npassword manager user-name "manager" sha1\n ${hash}\nno ip ssh\n` +
        `aaa authentication local-user "backup" group "backup" password sha1\n ${hash}\nno web-management\n`
    );
    expect(topIds(ast)).toEqual([
      'hostname "SW1"',
      'password manager user-name "manager" sha1',
      'no ip ssh',
      'aaa authentication local-user "backup" group "backup" password sha1',
      'no web-management',
    ]);
    expect(top(ast, 'password manager user-name "manager" sha1').children.map((c) => c.id)).toEqual([hash]);
  });

  test('device layout parses as before', () => {
    const ast = parse(
      'hostname "SW1"\nmodule 1 type j9728a\noobm\n   ip address dhcp-bootp\n   exit\n' +
        'vlan 1\n   name "DEFAULT_VLAN"\n   untagged 1-24\n   ip address dhcp-bootp\n   exit\n' +
        'router ospf\n   area backbone\n   exit\n' +
        'ip access-list extended "MGMT"\n   10 permit ip 192.0.2.0 0.0.0.255 any\n   exit\n' +
        'no ip ssh\nno web-management\npassword manager\n'
    );
    // Recorded at the commit before AOS-Switch statements became flat
    expect(outline(ast)).toBe(
      [
        'hostname "SW1"',
        'module 1 type j9728a',
        'oobm',
        '  ip address dhcp-bootp',
        'exit',
        'vlan 1',
        '  name "DEFAULT_VLAN"',
        '  untagged 1-24',
        '  ip address dhcp-bootp',
        'exit',
        'router ospf',
        '  area backbone',
        '  exit',
        'ip access-list extended "MGMT"',
        '  10 permit ip 192.0.2.0 0.0.0.255 any',
        'exit',
        'no ip ssh',
        'no web-management',
        'password manager',
      ].join('\n')
    );
  });
});
