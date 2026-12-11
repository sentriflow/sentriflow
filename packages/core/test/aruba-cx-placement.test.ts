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

const prefix = 'interface 1/1/1\n    no shutdown\n';
const session = 'ntp enable\ncli-session\n    timeout 1200\n!\n';
const central = 'aruba-central\n    disable\nssh server vrf default';
const login = 'aaa authentication login console group tacacs local\n!\n';
const https = 'https-server vrf default';

test.each([
  ['interface vlan 1\n!\n' + https, 'https-server'],
  [session + '!\n' + central, 'cli-session'],
  [session + '!\n' + central, 'aruba-central'],
  [login + central, 'aruba-central'],
])('CX confirms a complete peer in %s', (body, key) => {
  const doc = parsedDocument(vendor, prefix + body);
  const peer = doc.byFirstWord(key)[0]!;
  expect(doc.uncertainTopLevel(peer)).toBe(true);
  expect(doc.hasGlobalBoundary(peer)).toBe(true);
  for (const child of peer.children) expect(doc.hasGlobalBoundary(child)).toBe(false);
});

test.each([
  ['interface vlan 1\n' + https, 'https-server'],
  ['interface vlan 4095\n!\n' + https, 'https-server'],
  [session.replace('1200', '999999') + central, 'aruba-central'],
  [session.replace('!\n', '') + central, 'cli-session'],
  [login + central.replace('disable', 'disable extra'), 'aruba-central'],
  [login + central.replace('disable', 'disable\n    other'), 'aruba-central'],
])('CX leaves incomplete peers uncertain in %s', (body, key) => {
  const doc = parsedDocument(vendor, prefix + body);
  expect(doc.hasGlobalBoundary(doc.byFirstWord(key)[0]!)).toBe(false);
});

test('clipped or stale CLI session evidence cannot certify Central', () => {
  const text = prefix + session + central;
  const doc = parsedDocument(vendor, text);
  const cli = doc.byFirstWord('cli-session')[0]!;
  const peer = doc.byFirstWord('aruba-central')[0]!;
  const clipped = ConfigDocument.from({ roots: doc.topLevel().filter(node => node !== cli), vendor: doc.vendor, text });
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace('1200', '1800') });
  expect(clipped.hasGlobalBoundary(peer)).toBe(false);
  expect(stale.hasGlobalBoundary(peer)).toBe(false);
});

test.each([0, 4320, 4321])('CX timeout %i bounds both session and Central evidence', minutes => {
  const doc = parsedDocument(vendor, prefix + session.replace('1200', String(minutes)) + central);
  for (const key of ['cli-session', 'aruba-central']) {
    expect(doc.hasGlobalBoundary(doc.byFirstWord(key)[0]!)).toBe(minutes <= 4320);
  }
});

test('CX cannot omit a second CLI child across a comment', () => {
  const text = prefix + session + '    unknown';
  const doc = parsedDocument(vendor, text);
  const cli = doc.byFirstWord('cli-session')[0]!;
  expect(cli.children).toHaveLength(2);
  const copy = { ...cli, children: cli.children.slice(0, 1) };
  const roots = doc.topLevel().map(n => n === cli ? copy : n);
  expect(ConfigDocument.from({ roots, vendor: doc.vendor, text }).hasGlobalBoundary(copy)).toBe(false);
});
