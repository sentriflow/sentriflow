// packages/core/test/nxos-flat-global.test.ts
//
// `show running-config` on NX-OS prints global statements (`logging server`,
// `ntp server`, `snmp-server ...`) after interface, ACL, vrf context, router
// and QoS blocks. In flattened text (nothing indented) nothing but block
// starters ends a block, so these statements were taken as the body of the
// block before them. A statement that exists only in global configuration
// mode (CiscoNXOSSchema.topLevelStatements) ends every open block and is
// top-level; block-mode commands that start with the same words stay inside.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors/cisco-ios';
import { CiscoNXOSSchema } from '../src/parser/vendors/cisco-nxos';
import type { VendorSchema } from '../src/parser/VendorSchema';
import type { ConfigNode } from '../src/types/ConfigNode';

interface Shape {
  id: string;
  type?: string;
  children?: Shape[];
}

/** Top-level statements with their children, virtual_root runs unwrapped and comments dropped. */
const shape = (nodes: readonly ConfigNode[], withType = false): Shape[] => {
  const out: Shape[] = [];
  for (const node of nodes) {
    if (node.type === 'comment') continue;
    if (node.type === 'virtual_root') {
      out.push(...shape(node.children, withType));
      continue;
    }
    const children = shape(node.children, withType);
    const base: Shape = withType ? { id: node.id, type: node.type } : { id: node.id };
    out.push(children.length > 0 ? { ...base, children } : base);
  }
  return out;
};

const parse = (text: string, vendor: VendorSchema = CiscoNXOSSchema): Shape[] =>
  shape(new SchemaAwareParser({ vendor }).parse(text));

/** A block as flattened text lines and the shape it parses to. */
interface Block {
  name: string;
  lines: string[];
  shape: Shape[];
}

const BLOCKS: Block[] = [
  {
    name: 'interface',
    lines: ['interface Ethernet1/1', 'description uplink', 'ip address 192.0.2.1/30', 'no shutdown'],
    shape: [
      {
        id: 'interface Ethernet1/1',
        children: [{ id: 'description uplink' }, { id: 'ip address 192.0.2.1/30' }, { id: 'no shutdown' }],
      },
    ],
  },
  {
    name: 'ip access-list',
    lines: ['ip access-list ACL-MGMT', 'statistics per-entry', '10 permit ip 192.0.2.0/24 any'],
    shape: [
      {
        id: 'ip access-list ACL-MGMT',
        children: [{ id: 'statistics per-entry' }, { id: '10 permit ip 192.0.2.0/24 any' }],
      },
    ],
  },
  {
    name: 'vrf context',
    lines: ['vrf context management', 'ip domain-name example.net', 'ip name-server 192.0.2.53', 'ip route 0.0.0.0/0 192.0.2.254'],
    shape: [
      {
        id: 'vrf context management',
        children: [{ id: 'ip domain-name example.net' }, { id: 'ip name-server 192.0.2.53' }, { id: 'ip route 0.0.0.0/0 192.0.2.254' }],
      },
    ],
  },
  {
    name: 'router bgp',
    lines: [
      'router bgp 65001',
      'router-id 192.0.2.1',
      'neighbor 192.0.2.2',
      'remote-as 65002',
      'vrf TENANT',
      'address-family ipv4 unicast',
      'network 192.0.2.0/24',
    ],
    shape: [
      {
        id: 'router bgp 65001',
        children: [
          { id: 'router-id 192.0.2.1' },
          { id: 'neighbor 192.0.2.2', children: [{ id: 'remote-as 65002' }] },
          { id: 'vrf TENANT', children: [{ id: 'address-family ipv4 unicast', children: [{ id: 'network 192.0.2.0/24' }] }] },
        ],
      },
    ],
  },
  {
    name: 'router ospf',
    lines: ['router ospf 1', 'router-id 192.0.2.1', 'log-adjacency-changes detail'],
    shape: [{ id: 'router ospf 1', children: [{ id: 'router-id 192.0.2.1' }, { id: 'log-adjacency-changes detail' }] }],
  },
  {
    name: 'class-map',
    lines: ['class-map type qos match-any CM-VOICE', 'match dscp 46'],
    shape: [{ id: 'class-map type qos match-any CM-VOICE', children: [{ id: 'match dscp 46' }] }],
  },
  {
    name: 'policy-map',
    lines: ['policy-map type qos PM-IN', 'class CM-VOICE', 'set qos-group 5'],
    shape: [{ id: 'policy-map type qos PM-IN', children: [{ id: 'class CM-VOICE', children: [{ id: 'set qos-group 5' }] }] }],
  },
];

/** One line of each class of global-only statement. */
const GLOBALS = [
  'hostname leaf1',
  'switchname leaf1',
  'version 9.3(8) Bios:version 05.45',
  'logging server 192.0.2.20 6 use-vrf management',
  'logging timestamp milliseconds',
  'logging source-interface loopback0',
  'logging level authpriv 6',
  'logging logfile messages 6',
  'logging console 3',
  'logging monitor 3',
  'logging origin-id hostname',
  'logging module 3',
  'logging message interface type ethernet description',
  'logging rfc-strict 5424',
  'no logging console',
  'ntp server 192.0.2.30 use-vrf management',
  'ntp peer 192.0.2.31',
  'ntp authenticate',
  'ntp authentication-key 42 md5 example-key 7',
  'ntp trusted-key 42',
  'ntp access-group peer ACL-NTP',
  'ntp source-interface mgmt0',
  'ntp source 192.0.2.1',
  'ntp logging',
  'ntp master 8',
  'ntp distribute',
  'ntp commit',
  'clock timezone UTC 0 0',
  'clock summer-time CEST 5 sun mar 02:00 5 sun oct 03:00 60',
  'clock protocol ntp vdc 1',
  'snmp-server community example-community group network-operator',
  'snmp-server host 192.0.2.40 traps version 2c example-community',
  'aaa authentication login default group TACACS',
  'aaa authorization commands default group TACACS local',
  'aaa accounting default group TACACS',
  'aaa user default-role',
  'tacacs-server host 192.0.2.10 key 7 example-key',
  'radius-server host 192.0.2.11 key 7 example-key',
  'username admin password 5 $5$example role network-admin',
  'userpassphrase min-length 12 max-length 64',
  'password strength-check',
  'no password strength-check',
  'ssh login-attempts 3',
  'ssh key rsa 2048',
  'login block-for 120 attempts 3 within 60',
  'system login block-for 120 attempts 3 within 60',
  'login on-failure log',
  'nxapi http port 80',
  'copp profile strict',
  'boot nxos bootflash:/nxos.9.3.8.bin',
  'no feature telnet',
  'ip source-route',
  'no ip source-route',
  'system default switchport',
  'system default switchport shutdown',
  'no system default switchport',
  'spanning-tree port type edge default',
  'spanning-tree port type edge bpduguard default',
  'spanning-tree port type edge bpdufilter default',
  'spanning-tree port type network default',
  'spanning-tree port type normal default',
  'no spanning-tree port type edge bpduguard default',
];

const flat = (...lines: string[]): string => `${lines.join('\n')}\n`;

describe('NX-OS global-only statements after a block in flattened text', () => {
  for (const block of BLOCKS) {
    for (const global of GLOBALS) {
      test(`${block.name}, then ${global.split(' ').slice(0, 2).join(' ')}`, () => {
        const text = flat(...block.lines, global, 'cdp enable');
        // `cdp enable` exists in both modes: after a global statement it stays top-level
        expect(parse(text)).toEqual([...block.shape, { id: global }, { id: 'cdp enable' }]);
      });
    }
  }

  test('the flattened show running-config order: logging and NTP after interfaces, routing and QoS', () => {
    const text = flat(
      'version 9.3(8)',
      'hostname leaf1',
      'interface Ethernet1/1',
      'no shutdown',
      'interface mgmt0',
      'vrf member management',
      'ip address 192.0.2.5/24',
      'line console',
      'router ospf 1',
      'router-id 192.0.2.1',
      'logging server 192.0.2.20 6 use-vrf management',
      'logging timestamp milliseconds',
      'ntp server 192.0.2.30 use-vrf management',
      'ntp server 192.0.2.31 use-vrf management'
    );
    expect(parse(text)).toEqual([
      { id: 'version 9.3(8)' },
      { id: 'hostname leaf1' },
      { id: 'interface Ethernet1/1', children: [{ id: 'no shutdown' }] },
      {
        id: 'interface mgmt0',
        // `vrf member` is one line of the interface
        children: [{ id: 'vrf member management' }, { id: 'ip address 192.0.2.5/24' }],
      },
      // the bare `line console` is a block of its own, which `router ospf` ends
      { id: 'line console' },
      { id: 'router ospf 1', children: [{ id: 'router-id 192.0.2.1' }] },
      { id: 'logging server 192.0.2.20 6 use-vrf management' },
      { id: 'logging timestamp milliseconds' },
      { id: 'ntp server 192.0.2.30 use-vrf management' },
      { id: 'ntp server 192.0.2.31 use-vrf management' },
    ]);
  });

  test('batfish nxos_ntp: NTP statements after empty ACL headers are top-level', () => {
    const text = flat(
      '!RANCID-CONTENT-TYPE: cisco-nx',
      '!',
      'hostname nxos_ntp',
      '!',
      '',
      'ip access-list acl_peer',
      'ip access-list acl_serve',
      '',
      'ntp access-group peer acl_peer',
      'ntp access-group serve acl_serve',
      '',
      'ntp authenticate',
      'ntp authentication-key 1 md5 example-key 7',
      'ntp trusted-key 1',
      '',
      'ntp commit',
      'ntp distribute',
      '',
      'ntp peer 198.51.100.1',
      'ntp server 192.0.2.1',
      'ntp server 192.0.2.2 key 1',
      '',
      'ntp source-interface mgmt0'
    );
    expect(parse(text)).toEqual([
      { id: 'hostname nxos_ntp' },
      { id: 'ip access-list acl_peer' },
      { id: 'ip access-list acl_serve' },
      { id: 'ntp access-group peer acl_peer' },
      { id: 'ntp access-group serve acl_serve' },
      { id: 'ntp authenticate' },
      { id: 'ntp authentication-key 1 md5 example-key 7' },
      { id: 'ntp trusted-key 1' },
      { id: 'ntp commit' },
      { id: 'ntp distribute' },
      { id: 'ntp peer 198.51.100.1' },
      { id: 'ntp server 192.0.2.1' },
      { id: 'ntp server 192.0.2.2 key 1' },
      { id: 'ntp source-interface mgmt0' },
    ]);
  });

  test('CRLF line endings', () => {
    const text = ['interface Ethernet1/1', 'no shutdown', 'logging server 192.0.2.20', 'ntp server 192.0.2.30', ''].join('\r\n');
    expect(parse(text)).toEqual([
      { id: 'interface Ethernet1/1', children: [{ id: 'no shutdown' }] },
      { id: 'logging server 192.0.2.20' },
      { id: 'ntp server 192.0.2.30' },
    ]);
  });

  test('the case of the keywords does not matter', () => {
    expect(parse(flat('interface Ethernet1/1', 'no shutdown', 'LOGGING SERVER 192.0.2.20'))).toEqual([
      { id: 'interface Ethernet1/1', children: [{ id: 'no shutdown' }] },
      { id: 'LOGGING SERVER 192.0.2.20' },
    ]);
  });
});

describe('NX-OS block-mode commands that look global stay in their block', () => {
  const cases: { name: string; lines: string[]; shape: Shape[] }[] = [
    {
      name: 'interface: vrf member is one line, the lines after it stay in the interface',
      lines: ['interface Ethernet1/1', 'no switchport', 'vrf member v1', 'ip address 192.0.2.1/30', 'no ip redirects', 'no shutdown'],
      shape: [
        {
          id: 'interface Ethernet1/1',
          children: [
            { id: 'no switchport' },
            { id: 'vrf member v1' },
            { id: 'ip address 192.0.2.1/30' },
            { id: 'no ip redirects' },
            { id: 'no shutdown' },
          ],
        },
      ],
    },
    {
      name: 'interface: per-port spanning-tree and ip commands that are not global-only',
      lines: [
        'interface Ethernet1/2',
        'switchport',
        'spanning-tree port type edge',
        'spanning-tree port type edge trunk',
        'spanning-tree bpduguard enable',
        'spanning-tree port type normal',
        'ip proxy-arp',
        'ip source-route-foo',
      ],
      shape: [
        {
          id: 'interface Ethernet1/2',
          children: [
            { id: 'switchport' },
            { id: 'spanning-tree port type edge' },
            { id: 'spanning-tree port type edge trunk' },
            { id: 'spanning-tree bpduguard enable' },
            { id: 'spanning-tree port type normal' },
            { id: 'ip proxy-arp' },
            { id: 'ip source-route-foo' },
          ],
        },
      ],
    },
    {
      name: 'interface: logging event, ip, snmp trap and NTP interface forms',
      lines: [
        'interface Ethernet1/1',
        'logging event port link-status',
        'logging event port trunk-status',
        'ip access-group ACL-IN in',
        'ip ospf authentication message-digest',
        'snmp trap link-status',
        'ntp multicast client',
        'ntp broadcast',
        'no ntp disable',
        'cdp enable',
      ],
      shape: [
        {
          id: 'interface Ethernet1/1',
          children: [
            { id: 'logging event port link-status' },
            { id: 'logging event port trunk-status' },
            { id: 'ip access-group ACL-IN in' },
            { id: 'ip ospf authentication message-digest' },
            { id: 'snmp trap link-status' },
            { id: 'ntp multicast client' },
            { id: 'ntp broadcast' },
            { id: 'no ntp disable' },
            { id: 'cdp enable' },
          ],
        },
      ],
    },
    {
      name: 'vrf context: DNS and static routes',
      lines: ['vrf context management', 'ip domain-lookup', 'ip domain-list example.net', 'ip host leaf2 192.0.2.6', 'ipv6 route ::/0 2001:db8::1'],
      shape: [
        {
          id: 'vrf context management',
          children: [
            { id: 'ip domain-lookup' },
            { id: 'ip domain-list example.net' },
            { id: 'ip host leaf2 192.0.2.6' },
            { id: 'ipv6 route ::/0 2001:db8::1' },
          ],
        },
      ],
    },
    {
      name: 'router isis: hostname dynamic',
      lines: ['router isis UNDERLAY', 'net 49.0001.0000.0000.0001.00', 'hostname dynamic', 'log-adjacency-changes'],
      shape: [
        {
          id: 'router isis UNDERLAY',
          children: [{ id: 'net 49.0001.0000.0000.0001.00' }, { id: 'hostname dynamic' }, { id: 'log-adjacency-changes' }],
        },
      ],
    },
    {
      name: 'policy-map class: logging drop threshold',
      lines: ['policy-map type control-plane copp-system-p-policy-strict', 'class copp-system-p-class-critical', 'logging drop threshold 10'],
      shape: [
        {
          id: 'policy-map type control-plane copp-system-p-policy-strict',
          children: [{ id: 'class copp-system-p-class-critical', children: [{ id: 'logging drop threshold 10' }] }],
        },
      ],
    },
    {
      name: 'a switch whose name starts with "dynamic" is still a host name',
      lines: ['router isis UNDERLAY', 'hostname dynamic', 'hostname dynamic-leaf1'],
      shape: [{ id: 'router isis UNDERLAY', children: [{ id: 'hostname dynamic' }] }, { id: 'hostname dynamic-leaf1' }],
    },
    {
      name: 'a version line that is not a release (flow exporter version 9)',
      lines: ['interface Ethernet1/1', 'version 9'],
      shape: [{ id: 'interface Ethernet1/1', children: [{ id: 'version 9' }] }],
    },
  ];

  for (const c of cases) {
    test(c.name, () => {
      expect(parse(flat(...c.lines))).toEqual(c.shape);
    });
  }
});

describe('NX-OS global-only statements in indented text', () => {
  test('flattened and indented text parse to the same tree', () => {
    const indented = [
      'hostname leaf1',
      'interface Ethernet1/1',
      '  description uplink',
      '  logging event port link-status',
      'ip access-list ACL-MGMT',
      '  10 permit ip 192.0.2.0/24 any',
      'vrf context management',
      '  ip route 0.0.0.0/0 192.0.2.254',
      'router bgp 65001',
      '  neighbor 192.0.2.2',
      '    remote-as 65002',
      '  vrf TENANT',
      '    address-family ipv4 unicast',
      '      network 192.0.2.0/24',
      'class-map type qos match-any CM-VOICE',
      '  match dscp 46',
      'logging server 192.0.2.20 6 use-vrf management',
      'ntp server 192.0.2.30 use-vrf management',
      'snmp-server community example-community group network-operator',
      '',
    ].join('\n');
    const flattened = indented.replace(/^ +/gm, '');
    const full = (text: string): Shape[] => shape(new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(text), true);
    expect(full(flattened)).toEqual(full(indented));
    expect(parse(indented).map((s) => s.id)).toEqual([
      'hostname leaf1',
      'interface Ethernet1/1',
      'ip access-list ACL-MGMT',
      'vrf context management',
      'router bgp 65001',
      'class-map type qos match-any CM-VOICE',
      'logging server 192.0.2.20 6 use-vrf management',
      'ntp server 192.0.2.30 use-vrf management',
      'snmp-server community example-community group network-operator',
    ]);
  });

  test('an indented global-looking line stays in its block', () => {
    expect(parse('interface Ethernet1/1\n  logging server 192.0.2.20\n')).toEqual([
      { id: 'interface Ethernet1/1', children: [{ id: 'logging server 192.0.2.20' }] },
    ]);
  });

  test('a header without a body, right before a global-only statement, does not take it', () => {
    const text = 'interface Ethernet1/1\n  no shutdown\ninterface Ethernet1/2\nlogging server 192.0.2.20\n';
    expect(parse(text)).toEqual([
      { id: 'interface Ethernet1/1', children: [{ id: 'no shutdown' }] },
      { id: 'interface Ethernet1/2' },
      { id: 'logging server 192.0.2.20' },
    ]);
  });

  test('a flattened block in otherwise indented text ends at a global-only statement', () => {
    const text = 'interface Ethernet1/1\n  no shutdown\ninterface Ethernet1/2\nno shutdown\nntp server 192.0.2.30\n';
    expect(parse(text)).toEqual([
      { id: 'interface Ethernet1/1', children: [{ id: 'no shutdown' }] },
      { id: 'interface Ethernet1/2', children: [{ id: 'no shutdown' }] },
      { id: 'ntp server 192.0.2.30' },
    ]);
  });
});

describe('other vendors are unchanged', () => {
  test('Cisco IOS keeps the flattened-text rule: commands after a block stay in it', () => {
    expect(parse('interface GigabitEthernet0/1\nno shutdown\nlogging host 192.0.2.20\n', CiscoIOSSchema)).toEqual([
      { id: 'interface GigabitEthernet0/1', children: [{ id: 'no shutdown' }, { id: 'logging host 192.0.2.20' }] },
    ]);
  });
});
