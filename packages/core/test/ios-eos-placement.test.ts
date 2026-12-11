import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

test.each([
  ['cisco-ios', 'redundancy', 'no cdp log mismatch duplex', 'ip tcp synwait-time 10'],
  ['arista-eos', 'interface Ethernet2', 'ip routing', 'no ip routing'],
])('only confirms explicit global settings after an empty %s block', (vendor, header, first, second) => {
  const text = ['interface Ethernet1', '  shutdown', header, '!', first, '!', second, 'password example'].join('\n');
  const doc = parsedDocument(vendor, text);
  const flags = (d: ConfigDocument) => d.topLevel().slice(-3).map(n => d.hasGlobalBoundary(n));
  expect(flags(doc)).toEqual([true, true, false]);
  expect(flags(ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace(header, 'other') })))
    .toEqual([false, false, false]);
  expect(flags(parsedDocument(vendor, text.replace(first, 'description unknown')))).toEqual([false, false, false]);
  expect(flags(parsedDocument(vendor, text.replace(first, first + ' extra')))).toEqual([false, false, false]);
});

test.each([4, 5, 300, 301])('IOS SYN wait %i must be in range to continue the boundary', seconds => {
  const doc = parsedDocument('cisco-ios', [
    'interface Ethernet1', '  shutdown', 'redundancy', '!', 'ip tcp synwait-time ' + seconds, 'no cdp log mismatch duplex',
  ].join('\n'));
  const valid = seconds >= 5 && seconds <= 300;
  expect(doc.topLevel().slice(-2).map(n => doc.hasGlobalBoundary(n))).toEqual([valid, valid]);
});

test.each(['interface "incomplete', 'interface -', 'interface Management', 'interface Ethernet1/'])(
  'an incomplete EOS header cannot confirm a following command after %s', header => {
    const doc = parsedDocument('arista-eos', ['interface Ethernet1', '  shutdown', header, '!', 'ip routing'].join('\n'));
    const routing = doc.byFirstWord('ip')[0]!;
    expect(doc.hasGlobalBoundary(routing)).toBe(false);
  },
);
