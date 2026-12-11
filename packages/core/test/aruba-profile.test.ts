import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const preamble = 'interface vlan 10\n   shutdown\n!\nwlan virtual-ap "office"\n!\n';
const profile = 'mgmt-server profile "monitor"\n   no inline-dns-stats\n   no dns-stats\n!\n';
const peer = 'ap provisioning-profile "staff"\n!';
const parse = (text: string) => parsedDocument('aruba-wlc', text);

test.each(['\n', '\r\n'])('physical delimiters prove WLC profile placement with %j', newline => {
  const doc = parse((preamble + profile + '!\n' + peer).replaceAll('\n', newline));
  const peers = doc.topLevel().slice(-2);
  expect(peers.map(n => n.id)).toEqual(['mgmt-server profile "monitor"', 'ap provisioning-profile "staff"']);
  for (const node of peers) {
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(true);
  }
});

test.each([
  'password example-private\n!\n',
  'ap invented-profile "staff"\n!\n',
  'ap provisioning-profile "staff" extra\n!\n',
  'ap provisioning-profile "staff"\n !\n',
  'ap provisioning-profile "staff"\n',
])('a gap or an ambiguous command stops the profile chain at %j', fragment => {
  const doc = parse(preamble + fragment + peer);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each(['stale', 'clipped', 'missing'])('a %s profile cannot verify its successor', mode => {
  const text = preamble + profile + peer;
  const original = parse(text);
  const roots = structuredClone([...original.roots]);
  const nodes = roots.flatMap(node => node.type === 'virtual_root' ? node.children : [node]);
  const anchor = nodes.find(node => node.id.startsWith('mgmt-server'))!;
  if (mode === 'clipped') anchor.children.pop();
  if (mode === 'missing') anchor.children.shift();
  const doc = ConfigDocument.from({ roots, vendor: original.vendor,
    text: mode === 'stale' ? text.replace('no dns-stats', 'other') : text });
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each([
  ['aaa authentication via global-config', 'scheduler-profile "voice"'],
  ['aaa authentication via web-auth "remote"', 'web-server profile'],
  ['aaa authentication via web-auth "remote"', 'ucc teams'],
  ['ids dos-profile "access"', 'ids profile "edge"'],
  ['rf ht-radio-profile "radio-a"', 'rf spectrum-profile "radio-b"'],
  ['wlan ht-ssid-profile "staff"', 'wlan hotspot anqp-venue-name-profile "hotel"'],
  ['wlan ssid-profile "staff"', 'wlan hotspot hs2-profile "guest"'],
])('recognizes a separated peer after %s (%s)', (header, candidate) => {
  const text = 'interface vlan 10\n   shutdown\n!\n' + header + '\n!\n' + candidate + '\n!';
  const doc = parse(text);
  const node = doc.topLevel().at(-1)!;
  expect(node.id).toBe(candidate);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
});

test('a peer cannot establish placement without a physical separator after the anchor', () => {
  const doc = parse(preamble.slice(0, -2) + peer);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});
