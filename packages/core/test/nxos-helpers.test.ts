import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoNXOSSchema } from '../src/parser/vendors';
import { isNxosInterfaceEnabled } from '../src/helpers/cisco';

const enabled = (config: string): boolean => {
  const nodes = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(config);
  const node = nodes.find((n) => n.id.toLowerCase().startsWith('interface '));
  if (!node) throw new Error('no interface node in test config');
  return isNxosInterfaceEnabled(node);
};

describe('isNxosInterfaceEnabled', () => {
  const cases: Array<[string, string, boolean]> = [
    ['bare Ethernet stanza is not judged', 'interface Ethernet1/5\n', false],
    ['Ethernet with only a description', 'interface Ethernet1/5\n  description spare\n', false],
    ['Ethernet no shutdown', 'interface Ethernet1/5\n  no shutdown\n', true],
    ['Ethernet shutdown', 'interface Ethernet1/5\n  shutdown\n', false],
    ['Ethernet subinterface no shutdown', 'interface Ethernet1/1.10\n  no shutdown\n', true],
    ['Ethernet subinterface bare', 'interface Ethernet1/1.10\n  encapsulation dot1q 10\n', false],
    ['Vlan without no shutdown', 'interface Vlan10\n  ip address 198.51.100.1/24\n', false],
    ['Vlan with no shutdown', 'interface Vlan10\n  no shutdown\n  ip address 198.51.100.1/24\n', true],
    ['loopback', 'interface loopback0\n  ip address 192.0.2.1/32\n', true],
    ['loopback shutdown', 'interface loopback0\n  ip address 192.0.2.1/32\n  shutdown\n', false],
    ['mgmt0', 'interface mgmt0\n  vrf member management\n  ip address 192.0.2.5/24\n', true],
    ['port-channel', 'interface port-channel10\n  switchport\n', true],
    ['nve', 'interface nve1\n  source-interface loopback0\n', true],
    ['tunnel', 'interface Tunnel1\n  ip address 192.0.2.9/30\n', true],
    ['case-insensitive keywords', 'interface ethernet1/5\n  NO SHUTDOWN\n', true],
    ['case-insensitive shutdown', 'interface Ethernet1/5\n  no shutdown\n  SHUTDOWN\n', false],
  ];
  for (const [name, config, expected] of cases) {
    test(name, () => expect(enabled(config)).toBe(expected));
  }
});
