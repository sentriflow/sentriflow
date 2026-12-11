import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const header = 'ssl policy edge_1';
const body = [' pki-domain default', ' ssl minimum version tls1.2'];
const loghost = 'info-center loghost 192.0.2.11';
const lines = ['dhcp enable', '#', header, ...body, '#', loghost];

test.each(['\n', '\r\n'])('VRP resumes rule evidence after a complete SSL policy (%j)', (eol) => {
  const doc = parsedDocument('huawei-vrp', lines.join(eol));
  const policy = doc.byFirstWord('ssl')[0]!;
  expect(policy.children.map((child) => child.rawText.trim())).toEqual(body.map((line) => line.trim()));
  for (const node of [policy, doc.byFirstWord('info-center')[0]!]) {
    expect(doc.hasGlobalBoundary(node)).toBe(true);
    expect(doc.uncertainTopLevel(node)).toBe(true);
  }
});

test.each([
  ['ssl policy', '#'],
  ['ssl policy edge extra', '#'],
  [header, ...body, '# comment'],
  [header, ...body, ' #'],
  [header, ...body],
  [header, body[0], '', body[1], '#'],
  ['ssl policy edge extra', ...body, '#'],
  ['ssl policy', ...body, '#'],
  [header, ' pki-domain default', '  description nested', '#'],
])('rejects incomplete policy evidence beginning at %s', (...policy) => {
  const doc = parsedDocument('huawei-vrp', ['dhcp enable', '#', ...policy, loghost].join('\n'));
  expect(doc.hasGlobalBoundary(doc.byFirstWord('info-center')[0]!)).toBe(false);
});

test.each([0, 1])('a copied policy retaining %i child lines cannot establish scope', (keep) => {
  const text = lines.join('\n');
  const doc = parsedDocument('huawei-vrp', text);
  const roots = structuredClone(doc.roots);
  const policy = roots.flatMap((node) => node.children).find((node) => node.id === header);
  if (!policy) throw new Error('missing SSL policy');
  policy.children.splice(keep);
  const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(copy.hasGlobalBoundary(copy.byFirstWord('info-center')[0]!)).toBe(false);
  expect(copy.hasGlobalBoundary(copy.byFirstWord('ssl')[0]!)).toBe(false);
});

test('an edited source line invalidates a copied policy body', () => {
  const doc = parsedDocument('huawei-vrp', lines.join('\n'));
  const text = lines.join('\n').replace('pki-domain default', 'pki-domain different');
  const copy = ConfigDocument.from({ roots: structuredClone(doc.roots), vendor: doc.vendor, text });
  expect(copy.hasGlobalBoundary(copy.byFirstWord('info-center')[0]!)).toBe(false);
});

test('a complete policy needs evidence of global scope before the header', () => {
  const doc = parsedDocument('huawei-vrp', ['user-interface vty 0 4', header, ...body, '#', loghost].join('\n'));
  expect(doc.hasGlobalBoundary(doc.byFirstWord('info-center')[0]!)).toBe(false);
});

test('a malformed policy cannot fall through as a leaf when its body is clipped', () => {
  const text = lines.join('\n').replace(header, 'ssl policy edge extra');
  const doc = parsedDocument('huawei-vrp', text);
  const roots = structuredClone(doc.roots);
  const policy = roots.flatMap(n => n.type === 'virtual_root' ? n.children : [n]).find(n => n.id.startsWith('ssl policy'))!;
  policy.children.splice(0);
  const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(copy.hasGlobalBoundary(policy)).toBe(false);
  expect(copy.hasGlobalBoundary(copy.byFirstWord('info-center')[0]!)).toBe(false);
});
