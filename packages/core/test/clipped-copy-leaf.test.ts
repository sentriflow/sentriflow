import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

test.each([
  ['cisco-ios', 'access-list 10 permit 192.0.2.0 0.0.0.255', 'ipv6 access-list standard BLOCK permit ::ffff:192.0.2.0/120'],
  ['arista-eos', 'logging level ZTP informational', 'hostname leaf-01'],
  ['aruba-aoscx', 'interface vlan 1\n!', 'https-server vrf default'],
])('%s requires the source to agree that a peer has no body', (vendor, header, peer) => {
  const start = (vendor === 'aruba-aoscx' ? 'interface 1/1/1\n    no shutdown\n' : 'interface Ethernet1\n  shutdown\n') + header + '\n' + peer;
  const clean = parsedDocument(vendor, start);
  expect(clean.hasGlobalBoundary(clean.topLevel().at(-1)!)).toBe(true);
  for (const gap of ['', '\n', '!\n']) {
    const text = start + '\n' + gap + '  unknown';
    const doc = parsedDocument(vendor, text);
    const node = doc.topLevel().at(-1)!;
    expect(node.children).toHaveLength(1);
    expect(doc.hasGlobalBoundary(node)).toBe(false);
    const copy = { ...node, children: [] };
    const roots = doc.topLevel().map(n => n === node ? copy : n);
    const clipped = ConfigDocument.from({ roots, vendor: doc.vendor, text });
    expect(clipped.hasGlobalBoundary(copy)).toBe(false);
  }
});
