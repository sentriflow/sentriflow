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

// Bare `ip ssh` and `dhcp-snooping`, each followed by its own option lines.
const DEVICE_OPTIONS = `; J9850A Configuration Editor; Created on release #KB.16.11.0001
hostname "SW1"
module 1 type j9728a
ip ssh
ip ssh filetransfer
ip ssh timeout 60
dhcp-snooping
dhcp-snooping authorized-server 192.0.2.5
dhcp-snooping vlan 1 10
dhcp-snooping trust 24
vlan 1
   name "DEFAULT_VLAN"
   untagged 1-24
   ip address dhcp-bootp
   exit
no web-management
`;

// A hash printed on an indented line, then later statements of the same kinds.
const DEVICE_WRAPPED_HASH = `hostname "SW1"
module 1 type j9728a
include-credentials
password manager user-name "manager" sha1
 "0000000000000000000000000000000000000000"
password minimum-length 8
time timezone -480
aaa authentication local-user "backup" group "backup" password sha1
 "0000000000000000000000000000000000000000"
aaa authorization commands local
no tftp server
no telnet-server
vlan 1
   name "DEFAULT_VLAN"
   untagged 1-24
   exit
no ip ssh
`;

// The stacked 2930M listing of the Management and Configuration Guide: only
// `stacking` and `oobm` have indented bodies.
const DEVICE_STACKED = `
; hpStack_WC Configuration Editor; Created on release #WC.16.06.0000x
; Ver #13:03.f8.1c.9b.3f.bf.bb.ef.7c.59.fc.6b.fb.9f.fc.ff.ff.37.ef:49

stacking
   member 1 type "JL320A" mac-address 00005e-005300
   member 1 flexible-module A type JL081A
   exit
hostname "switch"
fault-finder multicast-storm sensitivity high action warn-and-disable
fault-finder multicast-storm 1/1 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/2 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/3 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/4 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/5 action warn-and-disable 100 percent 20
fault-finder multicast-storm 1/7 action warn-and-disable 10 pps 100
fault-finder multicast-storm 1/8 action warn-and-disable 10 percent 20
fault-finder multicast-storm 1/9 action warn-and-disable 10 percent 20
snmp-server community "public" unrestricted
oobm
   ip address dhcp-bootp
   member 1
      ip address dhcp-bootp
      exit

`;

// Each line as the AOS-S 16.11 Management and Configuration Guide or Access
// Security Guide documents it (documentation addresses in place of theirs),
// then `loop-protect`, `qos` and `banner` lines, which the two guides do not
// document. Bare `spanning-tree` was not a block starter before either.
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
  'loop-protect 1-4',
  'qos type-of-service diff-services',
  'banner motd "x"',
];

// Lines that are neither block starters nor in topLevelStatements: only the
// opener's own body (BlockStarterDef.body) can keep them out of it.
const PLAIN = ['time timezone -480', 'no tftp server'];

// One line per word of ArubaAOSSwitchSchema.topLevelStatements, none of them
// a block starter, so only the word list ends the flat vlan before them.
const GLOBAL_LINES = [
  'hostname "SW2"',
  'module 1 type j9728a',
  'include-credentials',
  'encrypt-credentials',
  'ip ssh filetransfer',
  'web-management ssl',
  'no telnet-server',
  'no password manager',
  'no console inactivity-timer',
  'no snmp-server community "public"',
  'snmpv3 enable',
  'no radius-server host 192.0.2.10',
  'no tacacs-server host 192.0.2.11',
  'no aaa authentication login privilege-mode',
  'no timesync',
  'no sntp server priority 1 192.0.2.30',
  'ntp server 192.0.2.30',
  'no logging 192.0.2.20',
  'no ip routing',
  'ip dns server-address priority 1 192.0.2.53',
  'ip authorized-managers 192.0.2.0 255.255.255.0 access manager',
  'crypto key generate ssh rsa bits 2048',
  'oobm',
  'trunk-load-balance L4-based',
  'No Web-Management',
];

describe('AOS-Switch flat text', () => {
  test.each(OPENERS)('%s does not take the unindented lines after it', (opener) => {
    const ast = parse(`hostname "SW1"\n${opener}\n${PLAIN.join('\n')}\nno ip ssh\n`);
    expect(topIds(ast)).toEqual(['hostname "SW1"', opener, ...PLAIN, 'no ip ssh']);
    expect(top(ast, opener).children).toEqual([]);
  });

  test.each(GLOBAL_LINES)('%s ends a flat vlan', (line) => {
    const ast = parse(`vlan 10\nname "USERS"\n${line}\n`);
    expect(topIds(ast)).toEqual(['vlan 10', line]);
    expect(top(ast, 'vlan 10').children.map((c) => c.id)).toEqual(['name "USERS"']);
  });

  test('a flat user-role context keeps its body', () => {
    const ast = parse(
      'hostname "SW1"\nmodule 1 type j9728a\naaa authorization user-role name "guest"\n' +
        'captive-portal-profile "cp"\nvlan-id 10\nreauth-period 3600\nexit\nno ip ssh\n'
    );
    expect(top(ast, 'aaa authorization user-role name "guest"').children.map((c) => c.id)).toEqual([
      'captive-portal-profile "cp"',
      'vlan-id 10',
      'reauth-period 3600',
    ]);
    expect(topIds(ast).at(-1)).toBe('no ip ssh');
  });

  test('the reported example keeps the marker and the statements at the top level', () => {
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

  // Device output whose tree changed with this fix: corrections, pinned here.
  // Rule results on the same texts: test/aosswitch-flat-text.test.ts in
  // rules-default.
  test('device: options after a bare ip ssh or dhcp-snooping are siblings', () => {
    expect(outline(parse(DEVICE_OPTIONS))).toBe(
      [
        'hostname "SW1"',
        'module 1 type j9728a',
        'ip ssh',
        'ip ssh filetransfer',
        'ip ssh timeout 60',
        'dhcp-snooping',
        'dhcp-snooping authorized-server 192.0.2.5',
        'dhcp-snooping vlan 1 10',
        'dhcp-snooping trust 24',
        'vlan 1',
        '  name "DEFAULT_VLAN"',
        '  untagged 1-24',
        '  ip address dhcp-bootp',
        'exit',
        'no web-management',
      ].join('\n')
    );
  });

  test('device: a wrapped hash does not make later statements of its kind take lines', () => {
    expect(outline(parse(DEVICE_WRAPPED_HASH))).toBe(
      [
        'hostname "SW1"',
        'module 1 type j9728a',
        'include-credentials',
        'password manager user-name "manager" sha1',
        '  "0000000000000000000000000000000000000000"',
        'password minimum-length 8',
        'time timezone -480',
        'aaa authentication local-user "backup" group "backup" password sha1',
        '  "0000000000000000000000000000000000000000"',
        'aaa authorization commands local',
        'no tftp server',
        'no telnet-server',
        'vlan 1',
        '  name "DEFAULT_VLAN"',
        '  untagged 1-24',
        'exit',
        'no ip ssh',
      ].join('\n')
    );
  });

  test('device: a listing with only stacking and oobm bodies keeps oobm at the top level', () => {
    expect(outline(parse(DEVICE_STACKED))).toBe(
      [
        'stacking',
        '  member 1 type "JL320A" mac-address 00005e-005300',
        '  member 1 flexible-module A type JL081A',
        'exit',
        'hostname "switch"',
        'fault-finder multicast-storm sensitivity high action warn-and-disable',
        'fault-finder multicast-storm 1/1 action warn-and-disable 100 percent 20',
        'fault-finder multicast-storm 1/2 action warn-and-disable 100 percent 20',
        'fault-finder multicast-storm 1/3 action warn-and-disable 100 percent 20',
        'fault-finder multicast-storm 1/4 action warn-and-disable 100 percent 20',
        'fault-finder multicast-storm 1/5 action warn-and-disable 100 percent 20',
        'fault-finder multicast-storm 1/7 action warn-and-disable 10 pps 100',
        'fault-finder multicast-storm 1/8 action warn-and-disable 10 percent 20',
        'fault-finder multicast-storm 1/9 action warn-and-disable 10 percent 20',
        'snmp-server community "public" unrestricted',
        'oobm',
        '  ip address dhcp-bootp',
        '  member 1',
        '    ip address dhcp-bootp',
        'exit',
      ].join('\n')
    );
  });
});
