import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const start = ['interface GigabitEthernet0/0', ' shutdown', 'redundancy', '!'];
const header = 'crypto keyring example-1';
const local = '  local-address 192.0.2.1';
const marker = 'PrivateExample72';
const key = '  pre-shared-key address 192.0.2.2 key ' + marker;
const group = [header, local, key, 'crypto keyring example-2', local, '!'];
const parse = (lines: string[]) => parsedDocument('cisco-ios', [...start, ...lines].join('\r\n'));

test('redundancy permits independently verified adjacent keyrings, never their keys', () => {
  const doc = parse(group);
  const peers = doc.byFirstWord('crypto');
  expect(peers.map(n => doc.hasGlobalBoundary(n))).toEqual([true, true]);
  expect(peers.every(n => doc.uncertainTopLevel(n))).toBe(true);
  expect(doc.hasGlobalBoundary(doc.byFirstWord('pre-shared-key')[0]!)).toBe(false);
  expectHiddenEverywhere('cisco-ios', doc.text!, [marker]);
});

test('adjacent keyrings allow trailing whitespace on a matching source header', () => {
  const doc = parse(group.map(line => line.startsWith('crypto') ? line + ' ' : line));
  expect(doc.byFirstWord('crypto').map(n => doc.hasGlobalBoundary(n))).toEqual([true, true]);
});

test('a complete transceiver body can precede a separate discovery command', () => {
  const doc = parse(['transceiver type all', ' monitoring', '!', 'lldp run', 'password example']);
  expect(doc.topLevel().slice(-3).map(n => doc.hasGlobalBoundary(n))).toEqual([true, true, false]);
});

test.each([
  [header, local, key + ' extra'], [header, local.trim()], [header, '  local-address 999.0.0.1'],
  [header, key], ['crypto keyring invalid extra', local], ['transceiver type all', ' other'],
].map(body => ({ body })))('a malformed body stops the chain %#', ({ body }) => {
  const doc = parse([...body, '!', 'lldp run']);
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([false, false]);
});

test.each(['stale', 'clipped', 'missing'])('rejects a %s keyring and preserves masking', variant => {
  const doc = parse(group);
  const roots = structuredClone(doc.roots);
  const first = roots.flatMap(n => n.type === 'virtual_root' ? n.children : [n]).find(n => n.id === header)!;
  if (variant === 'clipped') first.children.pop();
  if (variant === 'missing') first.children.shift();
  const text = variant === 'stale' ? doc.text!.replace('192.0.2.1', '192.0.2.3') : doc.text!;
  const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(copy.byFirstWord('crypto').map(n => copy.hasGlobalBoundary(n))).toEqual([false, false]);
  expect(SecretIndex.of(copy).maskedLine(start.length + 2)).not.toContain(marker);
});
