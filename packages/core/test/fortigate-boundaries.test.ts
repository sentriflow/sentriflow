import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const ends = (text: string) => {
  const doc = parsedDocument('fortinet-fortigate', text);
  return doc.byFirstWord('end').map(node => doc.hasGlobalBoundary(node));
};

test('only the matching outer end is a boundary, even for flat edits', () => {
  expect(ends('config system interface\nedit port1\nnext\nedit port2\nnext\nend\nend')).toEqual([true, false]);
  expect(ends('config system global\n# comment\n\nEND\r\n')).toEqual([true]);
  expect(ends('config system interface\nedit port1\nconfig secondaryip\nend\nnext\nend')).toEqual([false, true]);
  expect(ends('config system interface\nedit port1\nend')).toEqual([false]);
  expect(ends('end')).toEqual([false]);
});

test('end evidence does not spread to following commands or change masking uncertainty', () => {
  const doc = parsedDocument('fortinet-fortigate', 'config system global\nend\nset password example');
  const end = doc.byFirstWord('end')[0]!;
  expect(doc.uncertainTopLevel(end)).toBe(true);
  expect(doc.hasGlobalBoundary(end)).toBe(true);
  expect(doc.hasGlobalBoundary(doc.byFirstWord('set')[0]!)).toBe(false);
  const copy = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: 'config system admin\nend\nset password example' });
  expect(copy.hasGlobalBoundary(end)).toBe(false);
});

test('skips literal terminators inside a multiline value', () => {
  expect(ends('config system replacemsg admin pre_admin-disclaimer\nset buffer "notice\nend\nmore"\nend'))
    .toEqual([false, true]);
});

test.each(["set buffer 'notice", 'set buffer notice\\', 'config', 'edit'])(
  'does not certify an end after incomplete input %s', (line) => {
    expect(ends('config system replacemsg admin pre_admin-disclaimer\n' + line + '\nend\nmore"\nend'))
      .toEqual([false, false]);
  },
);

test('a clipped source cannot establish initial FortiOS depth', () => {
  const text = 'config global\nconfig system global\nset hostname foo\nend\nend';
  const doc = parsedDocument('fortinet-fortigate', text);
  const inner = doc.byFirstWord('end')[0]!;
  expect(doc.hasGlobalBoundary(inner)).toBe(false);
  const copy = ConfigDocument.from({
    roots: doc.roots.slice(1), vendor: doc.vendor, text: text.split('\n').slice(1).join('\n'), startLine: 1,
  });
  expect(copy.isTopLevel(inner)).toBe(true);
  expect(copy.hasGlobalBoundary(inner)).toBe(false);
});

test.each(['"notice\nx""', '\x00"notice', '\x1b"notice'])(
  'keeps quoted command text inside adjacent or normalized values %j', (value) => {
    expect(ends('config system global\nset buffer ' + value + '\nend\nmore"\nend')).toEqual([false, true]);
  },
);
