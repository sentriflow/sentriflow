import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const prefix = ['interface GigabitEthernet0/0', '  shutdown', 'ip vrf MGMT', '!', 'ip domain name example.org'];
const marker = 'ExampleMarker';
const settings = [
  'subscriber templating', 'multilink bundle-name authenticated',
  'license udi pid ISR4331/K9 sn ABC12345678', 'spanning-tree extend system-id',
  'username operator privilege 15 password 0 ' + marker,
];
const text = [...prefix, '!', settings.join('\r\n!\r\n')].join('\r\n');

test('only complete global settings continue the IOS VRF run, preserving masking', () => {
  const doc = parsedDocument('cisco-ios', text);
  const nodes = doc.topLevel().slice(-settings.length);
  expect(nodes.map(n => n.id)).toEqual(settings);
  for (const n of nodes) {
    expect(doc.uncertainTopLevel(n)).toBe(true);
    expect(doc.hasGlobalBoundary(n)).toBe(true);
  }
  expectHiddenEverywhere('cisco-ios', text, [marker]);
  const user = nodes.at(-1)!;
  const clipped = ConfigDocument.from({ roots: [structuredClone(user)], vendor: doc.vendor, text });
  expect(clipped.hasGlobalBoundary(clipped.firstStatement()!)).toBe(false);
  expect(SecretIndex.of(clipped).maskedLine(user.loc.startLine)).not.toContain(marker);
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace('templating', 'unknown') });
  expect(stale.hasGlobalBoundary(user)).toBe(false);
});

test.each([
  'subscriber templating extra', 'multilink bundle-name', 'license udi pid ISR4331/K9 sn',
  'license udi pid ../invalid sn ABC12345678', 'spanning-tree extend system-id extra',
  'username operator privilege 16 password 0 example', 'username operator privilege 15 password 0',
  'username operator privilege 15 password 0 example extra', 'route-target import 64512:1',
])('a VRF run stops at %s', setting => {
  const doc = parsedDocument('cisco-ios', [...prefix, setting, 'subscriber templating'].join('\n'));
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([false, false]);
});

test.each([25, 26])('IOS type 0 operand length %i controls placement without changing masking', length => {
  const token = 'ExampleValue123'.repeat(2).slice(0, length);
  const text = [...prefix, 'username operator privilege 15 password 0 ' + token, 'subscriber templating'].join('\n');
  const doc = parsedDocument('cisco-ios', text);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([length === 25, length === 25]);
  expectHiddenEverywhere('cisco-ios', text, [token]);
});
