// packages/core/test/fortinet-nested-tables.test.ts
// FortiOS tables nested in `config ipv6` (ip6-extra-addr, ip6-prefix-list, ...)
// keep the interfaces that follow them in `config system interface`.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { FortinetFortiGateSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import { getEditEntries, getEditEntryName, getTelnetAccessSettings, hasTelnetAccess } from '../src/helpers/fortinet';

const parse = (text: string): ConfigNode[] => new SchemaAwareParser({ vendor: FortinetFortiGateSchema }).parse(text);
const sectionNamed = (nodes: ConfigNode[], id: string): ConfigNode | undefined => nodes.find((n) => n.id === id);

// The shape of oxidized FortiGate-501E_vdomHAdown output (lines 79-87), with Telnet on the next interface.
const AFTER_EXTRA_ADDR = `config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.128
        set allowaccess ping
        config ipv6
            set ip6-address 2001:db8:cafe::/64
            set ip6-allowaccess ping
            config ip6-extra-addr
                edit fe80::42/64
                next
            end
        end
    next
    edit "port3"
        set vdom "yyyy"
        set ip 198.51.100.1 255.255.255.0
        set allowaccess ping telnet
    next
end
config system dns
    set primary 192.0.2.53
end
`;

describe('FortiOS tables nested in config ipv6', () => {
  test('the interfaces after an ip6-extra-addr table stay in config system interface', () => {
    const ast = parse(AFTER_EXTRA_ADDR);
    expect(ast.map((n) => n.id).filter((id) => id.startsWith('config') || id.startsWith('edit'))).toEqual([
      'config system interface',
      'config system dns',
    ]);
    const iface = sectionNamed(ast, 'config system interface');
    const entries = getEditEntries(iface as ConfigNode);
    expect(entries.map(getEditEntryName)).toEqual(['port1', 'port3']);
    expect(entries.map(hasTelnetAccess)).toEqual([false, true]);
    expect(getTelnetAccessSettings(entries[1] as ConfigNode)).toEqual(['allowaccess']);
  });

  test('the nested table and its entry keep their own blocks', () => {
    const iface = sectionNamed(parse(AFTER_EXTRA_ADDR), 'config system interface') as ConfigNode;
    const port1 = getEditEntries(iface)[0] as ConfigNode;
    const ipv6 = port1.children.find((c) => c.id === 'config ipv6') as ConfigNode;
    const extra = ipv6.children.find((c) => c.id === 'config ip6-extra-addr') as ConfigNode;
    expect(extra.children.map((c) => c.id).filter((id) => id.startsWith('edit'))).toEqual(['edit fe80::42/64']);
    expect(ipv6.children.map((c) => c.id)).toContain('set ip6-allowaccess ping');
    // blockDepth is a public ConfigNode field: edit 1, config ipv6 2, the nested table 3, its entry 4
    expect([port1.blockDepth, ipv6.blockDepth, extra.blockDepth, extra.children.find((c) => c.id.startsWith('edit'))?.blockDepth]).toEqual([1, 2, 3, 4]);
  });

  test('ip6-prefix-list and a second table in the same ipv6 block', () => {
    const text = `config system interface
    edit "internal"
        set vdom "root"
        config ipv6
            set ip6-mode static
            config ip6-prefix-list
                edit 2001:db8:1::/64
                    set autonomous-flag enable
                next
            end
            config ip6-extra-addr
                edit 2001:db8:2::1/64
                next
            end
        end
    next
    edit "wan1"
        set allowaccess ping telnet
    next
end
`;
    const iface = sectionNamed(parse(text), 'config system interface') as ConfigNode;
    const entries = getEditEntries(iface);
    expect(entries.map(getEditEntryName)).toEqual(['internal', 'wan1']);
    expect(entries.map(hasTelnetAccess)).toEqual([false, true]);
  });

  test('a table in a table of a normal firewall section is unchanged (BGP neighbor ranges)', () => {
    const text = `config router bgp
    set as 65001
    config neighbor
        edit 192.0.2.1
            set remote-as 65002
            config conditional-advertise
                edit "map1"
                    set condition-routemap "c"
                next
            end
        next
    end
    config redistribute "connected"
    end
end
`;
    const bgp = sectionNamed(parse(text), 'config router bgp') as ConfigNode;
    const neighbor = bgp.children.find((c) => c.id === 'config neighbor') as ConfigNode;
    const entry = neighbor.children.find((c) => c.id.startsWith('edit')) as ConfigNode;
    const table = entry.children.find((c) => c.id === 'config conditional-advertise') as ConfigNode;
    expect([neighbor.blockDepth, entry.blockDepth, table.blockDepth, table.children.find((c) => c.id.startsWith('edit'))?.blockDepth]).toEqual([2, 3, 4, 5]);
    expect(bgp.children.map((c) => c.id).filter((id) => id.startsWith('config'))).toEqual([
      'config neighbor',
      'config redistribute "connected"',
    ]);
  });
});
