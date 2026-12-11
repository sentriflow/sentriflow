import { ConfigDocument, SecretIndex } from '../src';
import { expect, test } from 'bun:test';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const vendor = 'aruba-aoscx';
const header = 'interface 1/1/1\n  no shutdown\n!\nuser operator group administrators password ciphertext ExamplePrivate';
const clock = 'clock timezone Europe/London';

test('CX password settings certify a complete global timezone for rules only', () => {
  const text = [header, clock].join('\n');
  const doc = parsedDocument(vendor, text);
  const peer = doc.topLevel().at(-1)!;
  expect(doc.uncertainTopLevel(peer)).toBe(true);
  expect(doc.hasGlobalBoundary(peer)).toBe(true);
  expectHiddenEverywhere(vendor, text, ['ExamplePrivate']);
});

test.each([
  [header, 'clock timezone'],
  [header, clock + ' extra'],
  [header, 'unknown', clock],
  [header, 'module 1/0 product-number JL123A', clock],
  [header, 'profile leaf extra', clock],
  [header + ' extra', clock],
  [header.replace('ciphertext', 'plaintext'), clock],
])('incomplete CX evidence stays uncertain %s %s', (...lines) => {
  const doc = parsedDocument(vendor, lines.join('\n'));
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test('CX validates each global command after a redacted account', () => {
  const peers = ['no ip icmp redirect', 'profile leaf', 'module 1/10 product-number JL123A', clock];
  const text = [header.replace('ExamplePrivate', '********'), ...peers].join('\n').replaceAll('\n', '\r\n');
  const doc = parsedDocument(vendor, text);
  const nodes = doc.topLevel().slice(-peers.length);
  expect(nodes.map(node => node.id)).toEqual(peers);
  for (const node of nodes) expect(doc.hasGlobalBoundary(node)).toBe(true);
});

test('omitted or stale CX account settings cannot certify the following command', () => {
  const text = [header, clock].join('\n');
  const doc = parsedDocument(vendor, text);
  const account = doc.byFirstWord('user')[0]!;
  const peer = doc.byFirstWord('clock')[0]!;
  const clipped = ConfigDocument.from({ roots: doc.roots.filter(root => root !== account), vendor: doc.vendor, text });
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace('operator', 'other') });
  expect(clipped.hasGlobalBoundary(peer)).toBe(false);
  expect(SecretIndex.of(clipped).maskedLine(account.loc.startLine)).not.toContain('ExamplePrivate');
  expect(stale.hasGlobalBoundary(peer)).toBe(false);
});
