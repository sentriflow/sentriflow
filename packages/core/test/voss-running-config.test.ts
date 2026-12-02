// packages/core/test/voss-running-config.test.ts
// Extreme VOSS / Fabric Engine `show running-config` does not indent: global
// commands and the lines of a configuration mode (interface, router, mgmt,
// i-sid, route-map, ...) all start in column 0, and a mode ends at `exit`
// (gecko#60). Only the mode entries listed in the VOSS 9.1 User Guide
// ("CLI command modes") open a section; `router isis enable`, `ssh`,
// `boot config flags ...`, `ip vrrp ...` and the like are commands.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { ExtremeVOSSSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';

/** Top-level lines: sections, and commands (which the parser groups under virtual roots). */
const parse = (text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: ExtremeVOSSSchema })
    .parse(text)
    .flatMap((n) => (n.type === 'virtual_root' ? n.children : [n]));

const config = readFileSync(join(import.meta.dir, 'fixtures/extreme-voss/running-config.txt'), 'utf-8');
const ast = parse(config);

const ids = (nodes: readonly ConfigNode[]): string[] => nodes.map((n) => n.id);
const roots = (id: string): ConfigNode[] => ast.filter((n) => n.id === id);
const root = (id: string): ConfigNode => {
  const found = roots(id);
  expect(found).toHaveLength(1);
  const node = found[0];
  if (!node) throw new Error(`no top-level node ${id}`);
  return node;
};

/** Configuration modes of VOSS 9.1 that appear in this running configuration. */
const MODE_ENTRY =
  /^(interface \S+|router (isis|bgp|vrf \S+)|mgmt clip|i-sid \d+ elan|route-map \S+ \d+|logical-intf isis \d+)\b/;

describe('VOSS running-config (unindented, blocks end at exit)', () => {
  test('only configuration modes are sections, and global commands have no children', () => {
    for (const node of ast) {
      if (node.type === 'section') {
        expect(node.id).toMatch(MODE_ENTRY);
      } else {
        expect({ id: node.id, children: ids(node.children) }).toEqual({ id: node.id, children: [] });
      }
    }
  });

  test('global commands after a block stay at the top level', () => {
    for (const id of [
      'boot config flags sshd',
      'spbm',
      'spbm ethertype 0x8100',
      'cli timeout 600',
      'mlt 1 enable',
      'vlan i-sid 10 20010',
      'i-sid name 20030 "Voice"',
      'router isis enable',
      'router bgp 65001 enable',
      'snmp-server name "VSP-CORE-01"',
      'ntp',
      'ntp server 10.0.0.10 enable',
      'syslog host 1 address 10.0.0.20',
      'syslog host 1 enable',
      'radius server host 10.0.0.30 key ****** used-by cli',
      'ssh',
    ]) {
      expect(root(id).type).toBe('command');
    }
  });

  test('ip vrrp lines belong to their interface Vlan block', () => {
    expect(ast.filter((n) => /^ip vrrp/.test(n.id))).toEqual([]);
    expect(ids(root('interface Vlan 10').children)).toEqual([
      'ip address 10.1.10.2 255.255.255.0 0',
      'ip vrrp version 2',
      'ip vrrp address 1 10.1.10.1',
      'ip vrrp 1 backup-master enable',
      'ip vrrp 1 enable',
    ]);
  });

  test('router isis blocks hold their lines; router isis enable is a global command', () => {
    const isis = roots('router isis');
    expect(isis.map((n) => ids(n.children))).toEqual([
      ['spbm 1', 'spbm 1 nick-name f.30.13', 'spbm 1 b-vid 4051-4052 primary 4051'],
      ['is-type l1', 'manual-area 49.0001', 'sys-name "VSP-CORE-01"'],
    ]);
    for (const node of isis) expect(node.type).toBe('section');
  });

  test('interface, mgmt, i-sid, logical-intf, route-map and router blocks end at exit', () => {
    expect(ids(root('interface GigabitEthernet 1/49').children)).toEqual([
      'isis',
      'isis spbm 1',
      'isis enable',
      'no shutdown',
    ]);
    expect(ids(root('interface mlt 1').children)).toEqual(['lacp enable key 1']);
    expect(ids(root('interface loopback 1').children)).toEqual(['ip address 1 10.255.0.1/255.255.255.255']);
    expect(ids(root('mgmt clip').children)).toEqual(['ip address 10.255.1.1/32', 'enable']);
    expect(ids(root('i-sid 20030 elan').children)).toEqual(['c-vid 30 port 1/21', 'untagged-traffic port 1/22']);
    expect(ids(root('logical-intf isis 1 dest-ip 192.0.2.10 name "remote-site"').children)).toEqual([
      'isis spbm 1 l1-metric 100',
    ]);
    expect(ids(root('route-map "reject" 1').children)).toEqual(['no permit', 'enable', 'match protocol local']);
    expect(ids(root('router bgp').children)).toEqual([
      'neighbor 10.0.0.2 remote-as 65002',
      'neighbor 10.0.0.2 enable',
    ]);
  });

  test('i-sid inside router vrf is a command of the VRF block', () => {
    expect(roots('router vrf green').map((n) => ids(n.children))).toEqual([
      ['ipvpn', 'i-sid 13990001', 'ipvpn enable'],
      ['isis redistribute direct', 'isis redistribute direct enable'],
    ]);
  });

  test('a VRF route-map nests under router vrf and both end at their exit', () => {
    const vrf = parse(`router vrf red
route-map "allow" 10
permit
enable
exit
exit
snmp-server name "sw"
`);
    expect(ids(vrf)).toEqual(['router vrf red', 'exit', 'snmp-server name "sw"']);
    const routeMap = vrf[0]?.children[0];
    expect(routeMap?.id).toBe('route-map "allow" 10');
    expect(ids(routeMap?.children ?? [])).toEqual(['permit', 'enable']);
  });
});
