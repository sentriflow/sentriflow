import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const prefix = 'interface Ethernet1\n shutdown\n';
const cases = [
  ['access-list 10 deny any', 'ipv6 access-list standard BLOCK\n  deny any', 'ipv6 access-list extended DENY\n  deny ipv6 any any', '!'],
  ['class-map type inspect WEB', 'zone-pair security A source LAN destination WAN\n service-policy type inspect OUT',
    'zone-pair security B source WAN destination LAN\n service-policy type inspect IN', ''],
  ['track 4 ip sla 4 reachability', 'ip route vrf CORP 192.0.2.0 255.255.255.0 198.51.100.1 tag 5 track 4',
    'ip route 192.0.2.0 255.255.255.0 198.51.100.1 track 4', ''],
];

test.each(cases)('IOS validates successive globals after %s', (header, first, second, end) => {
  const text = prefix + [header, '!', first, second, end].join('\n');
  const doc = parsedDocument('cisco-ios', text);
  const flags = (d: ConfigDocument) => d.topLevel().slice(-2).map(n => d.hasGlobalBoundary(n));
  expect(doc.topLevel().slice(-2).map(n => doc.uncertainTopLevel(n))).toEqual([true, true]);
  expect(flags(doc)).toEqual([true, true]);
  const malformed = text.replace(first, first + ' extra');
  expect(flags(parsedDocument('cisco-ios', malformed))).toEqual([false, false]);
  expect(flags(ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: malformed }))).toEqual([false, false]);
});

test.each([
  'ip route 192.0.2.0 255.0.255.0 198.51.100.1 track 4',
  'ip route 192.0.2.0 255.255.255.0 999.1.1.1 track 4',
  'ip route 192.0.2.0 255.255.255.0 198.51.100.1 tag 4294967296 track 4',
  'ip route 192.0.2.0 255.255.255.0 198.51.100.1 track 0',
])('invalid tracked route ends the run at %s', route => {
  const doc = parsedDocument('cisco-ios', prefix + 'track 4 ip sla 4 reachability\n!\n' + route);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each([500, 501, 1000, 1001])('IOS tracked route object number %i', id => {
  const doc = parsedDocument('cisco-ios', prefix + 'track 4 ip sla 4 reachability\n!\nip route 192.0.2.0 255.255.255.0 198.51.100.1 track ' + id);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(id <= 1000);
});

const aclSource = prefix + 'access-list 10 deny any\n!\nipv6 access-list standard BLOCK\n  deny any\n!\n';

test('a clipped IPv6 ACL cannot inherit global evidence from a numbered ACL', () => {
  const doc = parsedDocument('cisco-ios', aclSource);
  const roots = [...doc.roots];
  const original = doc.topLevel().at(-1)!;
  original.children.splice(0);
  const clipped = ConfigDocument.from({ roots, vendor: doc.vendor, text: aclSource });
  const acl = clipped.topLevel().at(-1)!;
  expect(acl.id).toBe('ipv6 access-list standard BLOCK');
  expect(clipped.hasGlobalBoundary(acl)).toBe(false);
});

test('a flattened deny cannot certify an IPv6 ACL or its body', () => {
  const doc = parsedDocument('cisco-ios', aclSource.replace('  deny any', 'deny any'));
  expect(doc.topLevel().slice(-2).map(n => n.id)).toEqual(['ipv6 access-list standard BLOCK', 'deny any']);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([false, false]);
});

test('a verified IPv6 ACL cannot confirm an arbitrary following command', () => {
  const doc = parsedDocument('cisco-ios', aclSource + 'unknown setting');
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([true, false]);
});
