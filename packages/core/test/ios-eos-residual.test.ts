import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

const ios = 'cisco-ios';
const eos = 'arista-eos';
const nat = 'ip nat inside source route-map BRANCH ';
const iface = 'interface GigabitEthernet0/1';
const mgmt = 'interface Management1';
const route = 'ip route 192.0.2.0/24 ';
test.each([
  [ios, iface, nat + 'interface GigabitEthernet0/2 vrf STAFF overload'],
  [ios, iface, nat + 'pool OUTSIDE'],
  [ios, 'ip vrf MGMT', 'ip domain name leaf.example'],
  [ios, 'redundancy', 'cdp run'],
  [ios, 'redundancy', 'lldp run'],
  [eos, mgmt, route + '192.0.2.1'],
  [eos, mgmt, route + 'Ethernet1 20'],
])('requires complete global syntax after %s %s for %s', (vendor, header, setting) => {
  const flags = (first: string) => {
    const doc = parsedDocument(vendor, ['interface Ethernet1', '  shutdown', header, '!', first, setting].join('\n'));
    return doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n));
  };
  expect(flags(setting)).toEqual([true, true]);
  expect(flags(setting + ' extra')).toEqual([false, false]);
  expect(flags('description unknown')).toEqual([false, false]);
});

test.each(['192.0.2.1 256', '999.0.0.1', 'Ethernet', 'Ethernet1 0'])('rejects unsupported EOS route target %s', target => {
  const doc = parsedDocument(eos, ['interface Ethernet1', '  shutdown', mgmt, route + target].join('\n'));
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test('EOS ip security is a block, not evidence for following commands', () => {
  const doc = parsedDocument(eos, 'interface Ethernet1\n  shutdown\naaa authorization exec default local\n!\nip security\n   profile example\n!\npassword example');
  const block = doc.byFirstWord('ip')[0]!;
  expect(doc.hasGlobalBoundary(block)).toBe(true);
  expect(doc.hasGlobalBoundary(doc.byFirstWord('password')[0]!)).toBe(false);
});

test.each(['a'.repeat(64), ('a'.repeat(63) + '.').repeat(4) + 'x', 'host..example'])(
  'invalid IOS domain %s does not confirm placement', name => {
    const doc = parsedDocument(ios, 'interface Ethernet1\n  shutdown\nip vrf MGMT\nip domain name ' + name);
    expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
  },
);

test('an empty EOS security block breaks the evidence chain', () => {
  const doc = parsedDocument(eos, 'interface Ethernet1\n  shutdown\naaa authorization exec default local\nip security\npassword example');
  expect(doc.hasGlobalBoundary(doc.byFirstWord('password')[0]!)).toBe(false);
});
