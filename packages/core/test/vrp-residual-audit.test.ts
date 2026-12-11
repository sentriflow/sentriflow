import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const portal = 'portal local-server load flash:/login.zip';
const clock = ' clock timezone Example minus 08:00:00';
const start = [' snmp-agent', '#', clock, '#'];
const vty = 'user-interface vty 5 14';
const pair = ['stack', '#', 'license', '#', 'warranty', '#'];

test.each(['\n', '\r\n'])('VRP confirms only isolated peers (%j)', eol => {
  const doc = parsedDocument('huawei-vrp', [...start, portal, '#', ' undo info-center enable', '#',
    ...pair, vty, '#', 'wlan ac', '#', 'return'].join(eol));
  for (const word of ['portal', 'license', 'warranty', 'wlan']) {
    const node = doc.byFirstWord(word)[0]!;
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(true);
  }
  expect(doc.hasGlobalBoundary(doc.byFirstWord('return')[0]!)).toBe(false);
});

test.each([
  [vty, ' #', 'wlan ac', '#'],
  [vty, '#', 'wlan ac'],
  ['user-interface vty 14 5', '#', 'wlan ac', '#'],
  ['user-interface vty 0 99', '#', 'wlan ac', '#'],
  [vty, '#', 'wlan ac extra', '#'],
  ['stack', '#', 'license', '#', 'warranty'],
  ['stack', '#', 'license', '# comment', 'warranty', '#'],
  ['stack', '#', 'warranty', '#'],
  ['interface Ethernet1', '#', 'license', '#', 'warranty', '#'],
  [...start, portal, ' #', ' undo info-center enable', '#'],
  [...start, portal + ' extra', '#', ' undo info-center enable', '#'],
  [clock, '#', portal, '#', ' undo info-center enable', '#'],
])('VRP rejects incomplete peer evidence after %s', (...lines) => {
  const doc = parsedDocument('huawei-vrp', lines.join('\n'));
  for (const node of doc.topLevel().filter(n => /^(portal|license|warranty|wlan)\b/.test(n.id))) {
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  }
});

test('VRP requires source-backed peers, including the end of the pair', () => {
  const text = pair.join('\n');
  const doc = parsedDocument('huawei-vrp', text);
  const copy = ConfigDocument.from({ roots: structuredClone(doc.roots), vendor: doc.vendor, text: text.replace('warranty', 'other') });
  expect(copy.hasGlobalBoundary(copy.byFirstWord('license')[0]!)).toBe(false);
});

test.each([[vty, '#', 'wlan ac', '#'], pair])('VRP rejects an omitted body after %s', (...lines) => {
  const text = [...lines, '  unknown'].join('\n');
  const doc = parsedDocument('huawei-vrp', text);
  const last = doc.topLevel().at(-1)!;
  expect(last.children).toHaveLength(1);
  const roots = doc.topLevel().map(n => n === last ? { ...n, children: [] } : n);
  const clipped = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(clipped.topLevel().some(n => clipped.hasGlobalBoundary(n))).toBe(false);
});
