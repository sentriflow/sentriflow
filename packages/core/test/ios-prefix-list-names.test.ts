import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor } from '../src';
import { parsedDocument } from './helpers/every-path';

const ios = 'cisco-ios';
const entry = 'ip prefix-list EDGE permit 192.0.2.0/24';
const host = 'hostname edge-1';
const marker = 'example-prefix-list-value';

describe('IOS IPv4 prefix-list hostname boundaries', () => {
  test.each([
    entry,
    'IP\tPREFIX-LIST EDGE_IN seq 5 DENY 0.0.0.0/0 le 32',
    'ip prefix-list EDGE-2 permit 198.51.100.0/24 ge 26',
    'ip prefix-list EDGE seq 10 permit 192.0.2.0/24 ge 25 le 30',
    'ip prefix-list EDGE deny 203.0.113.1/32',
    'ip prefix-list EDGE seq 4294967294 permit 192.0.2.0/24',
  ])('ends %s before one or more flat hostnames', (header) => {
    for (const names of [[host], [host, 'HOSTNAME edge-2']]) {
      const doc = parsedDocument(ios, [header, ...names, 'interface Loopback0'].join('\r\n'));
      expect(doc.firstStatement()?.children).toEqual([]);
      expect(doc.topLevel().slice(1).map((node) => node.id)).toEqual([...names, 'interface Loopback0']);
      expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', loc: { startLine: 1, endLine: names.length } });
      expect(doc.lineTable()?.statementAt(names.length)).toBe(doc.topLevel()[names.length]);
    }
  });

  test.each([
    'EDGE description example',
    'EDGE seq permit 192.0.2.0/24',
    'EDGE seq 0 deny 192.0.2.0/24',
    'EDGE seq 4294967295 deny 192.0.2.0/24',
    'EDGE permit 192.0.2.0',
    'EDGE permit 192.0.256.0/24',
    'EDGE permit 192.0.2.0/33',
    'EDGE permit 192.0.2.0/24 ge 24',
    'EDGE permit 192.0.2.0/24 le 23',
    'EDGE permit 192.0.2.0/24 ge 30 le 28',
    'EDGE permit 192.0.2.0/24 ge 33',
    'EDGE permit 192.0.2.0/24 le 33',
    'EDGE permit 192.0.2.0/24 ge',
    'EDGE permit 192.0.2.0/24 extra',
  ])('keeps the original body for ip prefix-list %s', (suffix) => {
    const doc = parsedDocument(ios, ['ip prefix-list ' + suffix, host].join('\n'));
    expect(doc.firstStatement()?.children[0]?.id).toBe(host);
  });

  test.each(['', '  '])('retains a mixed body when virtual roots are omitted (indent %j)', (indent) => {
    const text = [entry, host, indent + 'password AAA ' + marker].join('\n');
    const original = parsedDocument(ios, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, text, vendor: original.vendor });
    expect(copy.firstStatement()?.children[0]?.id).toBe(host);
    expect(SecretIndex.of(copy).maskedLine(2)).toBe(indent + 'password **** ****');
  });

  test('a filtered copy after exit retains uncertainty and masks password values', () => {
    const lines = [entry, host, 'hostname edge-2', 'exit', 'password AAA ' + marker];
    const original = parsedDocument(ios, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.children.length));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 1, text: lines.slice(1).join('\n') });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');
    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedLine(4)).toBe('password **** ****');
  });

  test('incremental edits to the prefix and body agree with full parsing', () => {
    const parser = new IncrementalParser({ vendor: getVendor(ios) });
    const lines = [entry, host, 'interface Loopback0', 'interface Loopback1'];
    const repeated = lines.toSpliced(2, 0, 'hostname edge-2');
    const edits = [
      lines, repeated, repeated.with(0, entry + ' ge'), repeated,
      repeated.toSpliced(3, 0, 'password AAA ' + marker), repeated,
      lines.with(1, '  ' + host), lines, lines.toSpliced(2, 0, '  password ' + marker), lines,
    ];
    for (const [i, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, i + 1).roots).toEqual(parsedDocument(ios, text).roots);
    }
  });
});
