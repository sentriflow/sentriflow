import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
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

const inlinePrefix = prefix + 'access-list 10 permit 192.0.2.0 0.0.0.255\n';
const inlineAcl = 'ipv6 access-list standard BLOCK permit ::ffff:192.0.2.0/120';

test('an inline mapped IPv6 ACL confirms only its own placement', () => {
  const text = inlinePrefix + inlineAcl + '\n!\nunknown setting';
  const doc = parsedDocument('cisco-ios', text);
  const acl = doc.topLevel().at(-2)!;
  expect(doc.uncertainTopLevel(acl)).toBe(true);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([true, false]);
  expect(ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace('/120', '/129') })
    .hasGlobalBoundary(acl)).toBe(false);
});

test.each(['::ffff:192.0.2.0/129', '::ffff:999.0.2.0/120', '::ffff:192.0.2.0', '::ffff:192.0.2.0/120 extra'])(
  'invalid inline IPv6 ACL stays uncertain for %s', operand => {
    const doc = parsedDocument('cisco-ios', inlinePrefix + inlineAcl.replace('::ffff:192.0.2.0/120', operand));
    expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
  },
);

test('end can leave VTY configuration even after two separators', () => {
  const doc = parsedDocument('cisco-ios', prefix + 'line vty 5 15\n!\n!\nend\n');
  const end = doc.topLevel().at(-1)!;
  expect(doc.uncertainTopLevel(end)).toBe(true);
  expect(doc.hasGlobalBoundary(end)).toBe(false);
});

test('IOS requires consecutive source-backed endpoints after a separated empty VTY range', () => {
  const text = prefix + 'line vty 16 31\n!\nntp server 192.0.2.1\ntacacs-server host 192.0.2.2 key 7 070C31\nend';
  const doc = parsedDocument('cisco-ios', text);
  const host = doc.byFirstWord('tacacs-server')[0]!;
  expect(doc.hasGlobalBoundary(host)).toBe(true);
  expect(doc.uncertainTopLevel(host)).toBe(true);
  expect(SecretIndex.of(doc).maskedLine(host.loc.startLine)).not.toContain('070C31');
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
  for (const source of [undefined, text.replace('!', '! note'), text.replace('192.0.2.1', '192.0.2.3')]) {
    const copy = ConfigDocument.from({ roots: [...doc.roots], text: source, vendor: doc.vendor });
    expect(copy.hasGlobalBoundary(host)).toBe(false);
  }
});

test.each([95, 96, 104, 128, 129])('mapped ACL prefix length %i includes the fixed IPv6 portion', length => {
  const text = inlinePrefix + inlineAcl.replace('192.0.2.0/120', '0.0.0.0/' + length);
  const doc = parsedDocument('cisco-ios', text);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(length >= 96 && length <= 128);
});
