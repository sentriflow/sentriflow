import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const route = 'ip route 192.0.2.0/24 198.51.100.1 tag 42';
const fixture = (first: string) => [
  'interface Ethernet1', '   shutdown', 'interface Management1', '!', first,
  'ip route 192.0.2.0/24 Ethernet1', 'ip route 192.0.2.0/24 Ethernet1 5',
  'ip route 192.0.2.0/24 198.51.100.1 5', '!', 'ip routing', 'description unknown',
].join('\n');

test('EOS tagged static route and independently recognised peers after an empty interface', () => {
  const text = fixture(route);
  const doc = parsedDocument('arista-eos', text);
  const peers = doc.topLevel().slice(-6);
  expect(peers.every(node => doc.uncertainTopLevel(node))).toBe(true);
  expect(peers.map(node => doc.hasGlobalBoundary(node))).toEqual([true, true, true, true, true, false]);
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace('tag 42', 'tag 43') });
  expect(peers.some(node => stale.hasGlobalBoundary(node))).toBe(false);
});

test.each(['tag', 'tag -1', 'tag 4294967296', 'tag 42 extra', 'tag 42 tag 43', 'tag 1.5'])(
  'EOS invalid route suffix %s cannot confirm later peers', suffix => {
    const doc = parsedDocument('arista-eos', fixture(route.replace('tag 42', suffix)));
    expect(doc.topLevel().slice(-6).some(node => doc.hasGlobalBoundary(node))).toBe(false);
  },
);

test.each(['192.0.2.0/33 198.51.100.1', '192.0.2.0/24 198.51.100.256', '192.0.2.0/24 Ethernet1'])(
  'EOS only confirms tagged routes with a valid IPv4 prefix and next hop (%s)', operands => {
    const doc = parsedDocument('arista-eos', fixture('ip route ' + operands + ' tag 42'));
    expect(doc.topLevel().slice(-6).some(node => doc.hasGlobalBoundary(node))).toBe(false);
  },
);

const groups = [
  ['vrf definition BLUE', 'ip route vrf GREEN 192.0.2.1 255.255.255.255 Null0', 'ip route vrf BLUE 192.0.2.2 255.255.255.255 Null0'],
  ['logging level ZTP informational', 'hostname leaf-01', 'ip domain-name lab.example.org'],
  ['ip prefix-list TEST seq 10 permit 192.0.2.0/24', 'ip community-list GROUP permit 64512:10 64512:20'],
] as const;

for (const [header, ...peers] of groups) {
  test('EOS limits evidence to complete peers after ' + header, () => {
    const text = ['interface Ethernet1', '   shutdown', header, '!', ...peers, 'description unknown'].join('\n');
    const doc = parsedDocument('arista-eos', text);
    const tail = doc.topLevel().slice(-peers.length - 1);
    expect(tail.every(node => doc.uncertainTopLevel(node))).toBe(true);
    expect(tail.map(node => doc.hasGlobalBoundary(node))).toEqual([...peers.map(() => true), false]);
    const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace(header, 'other') });
    expect(tail.some(node => stale.hasGlobalBoundary(node))).toBe(false);
    for (const changed of [header, peers[0]!]) {
      const copy = parsedDocument('arista-eos', text.replace(changed, changed + ' extra'));
      expect(copy.topLevel().slice(-tail.length).some(node => copy.hasGlobalBoundary(node))).toBe(false);
    }
  });
}

test.each([
  [groups[0][0], 'ip route vrf BLUE 192.0.2.256 255.255.255.255 Null0'],
  [groups[0][0], 'ip route vrf BLUE 192.0.2.0 255.255.255.0 Null0'],
  [groups[1][0], 'hostname -leaf'],
  [groups[1][0], 'ip domain-name lab..example.org'],
  [groups[2][0], 'ip community-list GROUP permit 64512:65536'],
  [groups[2][0], 'ip community-list GROUP permit 65536:0 64512:1'],
])('EOS rejects unsupported peer after %s (%s)', (header, peer) => {
  const doc = parsedDocument('arista-eos', ['interface Ethernet1', '   shutdown', header, peer].join('\n'));
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});
