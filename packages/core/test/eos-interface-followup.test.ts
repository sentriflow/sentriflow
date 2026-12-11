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
