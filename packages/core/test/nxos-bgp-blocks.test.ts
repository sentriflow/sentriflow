// packages/core/test/nxos-bgp-blocks.test.ts
//
// Blocks of an NX-OS `router bgp` section: an address family under a VRF
// neighbour (depth 3), `template peer-session` / `template peer-policy`
// sections, and the neighbour address-family line `route-map <name> in|out`,
// which is not the global `route-map <name> [permit|deny] [seq]` block.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoNXOSSchema } from '../src/parser/vendors/cisco-nxos';
import type { ConfigNode } from '../src/types/ConfigNode';

interface Shape {
  id: string;
  children?: Shape[];
}

const shape = (nodes: readonly ConfigNode[]): Shape[] =>
  nodes.flatMap((node): Shape[] => {
    if (node.type === 'comment') return [];
    if (node.type === 'virtual_root') return shape(node.children);
    const children = shape(node.children);
    return [children.length > 0 ? { id: node.id, children } : { id: node.id }];
  });

const parse = (text: string): Shape[] => shape(new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(text));
const flatten = (text: string): string =>
  text
    .split('\n')
    .map((l) => l.trim())
    .join('\n');

describe('NX-OS router bgp blocks', () => {
  test('a VRF neighbour keeps its address family and later VRF neighbours stay in the VRF', () => {
    const text = `router bgp 65001
  vrf A
    neighbor 203.0.113.6
      remote-as 65004
      address-family ipv4 unicast
        maximum-prefix 10
    neighbor 203.0.113.10
      remote-as 65009
      address-family ipv4 unicast
        maximum-prefix 20
  neighbor 198.51.100.2
    remote-as 65002
    address-family ipv4 unicast
      maximum-prefix 30
  address-family ipv4 unicast
    network 192.0.2.0/24
`;
    const af = (n: string): Shape => ({ id: 'address-family ipv4 unicast', children: [{ id: `maximum-prefix ${n}` }] });
    expect(parse(text)).toEqual([
      {
        id: 'router bgp 65001',
        children: [
          {
            id: 'vrf A',
            children: [
              { id: 'neighbor 203.0.113.6', children: [{ id: 'remote-as 65004' }, af('10')] },
              { id: 'neighbor 203.0.113.10', children: [{ id: 'remote-as 65009' }, af('20')] },
            ],
          },
          { id: 'neighbor 198.51.100.2', children: [{ id: 'remote-as 65002' }, af('30')] },
          { id: 'address-family ipv4 unicast', children: [{ id: 'network 192.0.2.0/24' }] },
        ],
      },
    ]);
  });

  test('flat text: a VRF neighbour address family stays in its neighbour', () => {
    const text = `router bgp 65001
vrf A
neighbor 203.0.113.6
remote-as 65004
address-family ipv4 unicast
maximum-prefix 10
neighbor 203.0.113.10
remote-as 65009
`;
    const tree = parse(text)[0]?.children ?? [];
    const first = tree.find((n) => n.id === 'neighbor 203.0.113.6');
    expect(first?.children?.map((c) => c.id)).toEqual(['remote-as 65004', 'address-family ipv4 unicast']);
    expect(first?.children?.[1]?.children?.map((c) => c.id)).toEqual(['maximum-prefix 10']);
    expect(tree.map((n) => n.id)).toContain('neighbor 203.0.113.10');
  });

  const TEMPLATES = `router bgp 65001
  template peer-session SESS
    remote-as 65002
  template peer-policy PP
    maximum-prefix 1000
  neighbor 198.51.100.2
    inherit peer-session SESS
    address-family ipv4 unicast
      inherit peer-policy PP 10
`;
  const TEMPLATE_TREE: Shape[] = [
    {
      id: 'router bgp 65001',
      children: [
        { id: 'template peer-session SESS', children: [{ id: 'remote-as 65002' }] },
        { id: 'template peer-policy PP', children: [{ id: 'maximum-prefix 1000' }] },
        {
          id: 'neighbor 198.51.100.2',
          children: [{ id: 'inherit peer-session SESS' }, { id: 'address-family ipv4 unicast', children: [{ id: 'inherit peer-policy PP 10' }] }],
        },
      ],
    },
  ];
  test('peer-session and peer-policy templates are sections, indented and flat', () => {
    expect(parse(TEMPLATES)).toEqual(TEMPLATE_TREE);
    expect(parse(flatten(TEMPLATES))).toEqual(TEMPLATE_TREE);
  });

  const NEIGHBOUR_MAPS = `router bgp 65001
  neighbor 198.51.100.2
    remote-as 65002
    address-family ipv4 unicast
      route-map IN in
      route-map OUT out
      maximum-prefix 100
  neighbor 198.51.100.6
    remote-as 65003
`;
  const MAP_TREE: Shape[] = [
    {
      id: 'router bgp 65001',
      children: [
        {
          id: 'neighbor 198.51.100.2',
          children: [
            { id: 'remote-as 65002' },
            { id: 'address-family ipv4 unicast', children: [{ id: 'route-map IN in' }, { id: 'route-map OUT out' }, { id: 'maximum-prefix 100' }] },
          ],
        },
        { id: 'neighbor 198.51.100.6', children: [{ id: 'remote-as 65003' }] },
      ],
    },
  ];
  test('a neighbour "route-map <name> in|out" line is not a route-map block, indented and flat', () => {
    expect(parse(NEIGHBOUR_MAPS)).toEqual(MAP_TREE);
    expect(parse(flatten(NEIGHBOUR_MAPS))).toEqual(MAP_TREE);
  });

  test('the global route-map forms still open a block', () => {
    for (const header of ['route-map RM permit 10', 'route-map RM deny 20', 'route-map RM permit', 'route-map RM 30', 'route-map RM', 'route-map RM pbr-statistics']) {
      const text = `router bgp 65001\n  router-id 192.0.2.1\n${header}\n  match ip address prefix-list PL\n  set community 65001:1\n`;
      expect(parse(text)).toEqual([
        { id: 'router bgp 65001', children: [{ id: 'router-id 192.0.2.1' }] },
        { id: header, children: [{ id: 'match ip address prefix-list PL' }, { id: 'set community 65001:1' }] },
      ]);
      expect(parse(flatten(text))[1]?.id).toBe(header);
    }
  });
});
