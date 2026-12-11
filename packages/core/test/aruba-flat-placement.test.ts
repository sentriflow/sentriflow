import { ConfigDocument } from '../src';
import { expect, test } from 'bun:test';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

// One indented block in an otherwise flattened export makes later profile
// bodies appear at the root. Their placement is still ambiguous for rules.
const prefix = 'ap system-profile "office"\n    session-acl ""\n!\n';
const vendor = 'aruba-wlc';

test.each([
  ['aaa authentication-server tacacs "primary"', ['host "192.0.2.1"', 'key "examplePrivate"']],
  ['aaa authentication-server radius "secondary"', [
    'host "192.0.2.2"', 'key "examplePrivate"', 'nas-identifier "controller"', 'nas-ip 192.0.2.3',
  ]],
  ['wlan ssid-profile "staff"', ['essid "staff"', 'wpa-passphrase "examplePrivate"', 'opmode wpa2-psk-aes']],
  ['vlan 42', ['no shutdown']],
] as const)('flattened body of %s cannot certify global commands', (header, body) => {
  const text = prefix + [header, ...body, '!'].join('\n');
  const doc = parsedDocument(vendor, text);
  const lines = doc.topLevel().slice(-body.length);
  expect(lines.map(line => line.id)).toEqual([...body]);
  for (const line of lines) {
    expect(doc.uncertainTopLevel(line)).toBe(true);
    expect(doc.hasGlobalBoundary(line)).toBe(false);
  }
  if (text.includes('examplePrivate')) expectHiddenEverywhere(vendor, text, ['examplePrivate']);
});

test('a separator after flattened RADIUS settings does not identify the next redundancy scope', () => {
  const text = prefix + [
    'aaa authentication-server radius "staff"', 'host "192.0.2.2"', 'key "exampleRadius"', '!',
    'preemption', 'state-sync', 'pre-shared-key "examplePsk"',
    'controller 192.0.2.3 role active', 'controller 192.0.2.4 role standby', '!',
  ].join('\n');
  const doc = parsedDocument(vendor, text);
  for (const node of doc.topLevel().slice(-5)) {
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  }
  expectHiddenEverywhere(vendor, text, ['exampleRadius', 'examplePsk']);
});

const via = prefix + 'aaa authentication via web-auth "staff"\n!\n';
const flow = 'openflow-profile\n   controller-ip "control" 6633\n   bind-vlan 1-4094\n!\n';
const dump = 'dump-collection-profile "monitor"\n!';
const wired = 'ap wired-port-profile "staff"\n   wired-ap-profile "office"\n   aaa-profile "users"\n!\n';
const gps = 'gps service-profile "office"\n!';

test.each([
  [via + wired + gps, 'aaa-profile', 'gps'],
  [via + flow.replace('openflow', 'OPENFLOW') + dump, 'bind-vlan', 'dump-collection-profile'],
  [via + flow + dump, 'bind-vlan', 'dump-collection-profile'],
  [prefix + wired + gps, 'aaa-profile', 'gps'],
])('only the separated peer gains placement in %s', (text, nested, peer) => {
  const doc = parsedDocument(vendor, text);
  expect(doc.hasGlobalBoundary(doc.byFirstWord(nested)[0]!)).toBe(false);
  expect(doc.hasGlobalBoundary(doc.byFirstWord(peer)[0]!)).toBe(true);
});

test.each([
  via + flow.replace('   bind-vlan', 'bind-vlan') + dump,
  via + flow.replace('6633', '99999') + dump,
  via + flow.replace('1-4094', '1-4095') + dump,
  prefix + wired.replace('   aaa-profile', 'aaa-profile') + gps,
  prefix + wired.replace('wired-ap-profile', 'other-profile') + gps,
])('ambiguous split profiles stop the chain in %s', text => {
  const doc = parsedDocument(vendor, text);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each([
  [via + flow + dump, 'controller-ip', 'bind-vlan'],
  [prefix + wired + gps, 'aaa-profile', 'wired-ap-profile'],
])('missing or stale split body lines invalidate later evidence in %s', (text, split, body) => {
  const doc = parsedDocument(vendor, text);
  const missing = doc.byFirstWord(split)[0]!;
  const clipped = ConfigDocument.from({ roots: doc.roots.filter(root => root !== missing), vendor: doc.vendor, text });
  expect(clipped.hasGlobalBoundary(clipped.topLevel().at(-1)!)).toBe(false);
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace(body, 'other') });
  expect(stale.hasGlobalBoundary(stale.topLevel().at(-1)!)).toBe(false);
});

test.each(['', '   '])('VRRP shutdown state with indent "%s" remains uncertain along with the end marker', indent => {
  const text = prefix + [
    'vrrp 1', indent + 'ip address 192.0.2.1', indent + 'vlan 42', indent + 'no shutdown', '!', 'end',
  ].join('\n');
  const doc = parsedDocument(vendor, text);
  const tail = doc.topLevel().slice(-2);
  expect(tail.map(node => node.id)).toEqual(['no shutdown', 'end']);
  for (const node of tail) {
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  }
});
