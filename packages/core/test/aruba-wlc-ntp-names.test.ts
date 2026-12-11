import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor } from '../src';
import { parsedDocument } from './helpers/every-path';

const wlc = 'aruba-wlc';
const entry = 'ntp server 10.0.0.1';
const iburst = entry + ' iburst';
const host = 'hostname wlc-1';
const marker = 'example-wlc-value';

describe('Aruba WLC NTP server hostname boundaries', () => {
  test.each([
    entry,
    iburst,
    'NTP SERVER 192.0.2.10\tIBURST',
    'NTP\tSERVER 192.0.2.1',
  ])('ends %s before one or more flat hostnames', (header) => {
    for (const names of [[host], [host, 'HOSTNAME wlc-2']]) {
      const doc = parsedDocument(wlc, [header, ...names, 'interface vlan 100'].join('\r\n'));
      expect(doc.firstStatement()?.children).toEqual([]);
      expect(doc.topLevel().slice(1).map((node) => node.id)).toEqual([...names, 'interface vlan 100']);
      expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', loc: { startLine: 1, endLine: names.length } });
      expect(doc.lineTable()?.statementAt(names.length)).toBe(doc.topLevel()[names.length]);
    }
  });

  test.each([
    'ntp server',
    'ntp server 192.0.2.256',
    'ntp server 192.0.2.1 extra',
    'ntp server 192.0.2.256 iburst',
    'ntp server iburst',
    entry + ' iburst extra',
    entry + ' iburst iburst',
    entry + 'iburst',
    'ntp peer 192.0.2.1',
    'ntp authenticate',
  ])('keeps the original body for %s', (header) => {
    const doc = parsedDocument(wlc, [header, host].join('\n'));
    expect(doc.firstStatement()?.children[0]?.id).toBe(host);
  });

  test('retains an indented hostname under the server', () => {
    const doc = parsedDocument(wlc, [entry, '  ' + host].join('\n'));
    expect(doc.firstStatement()?.children[0]?.id).toBe(host);
  });

  test.each([[entry, ''], [entry, '  '], [iburst, ''], [iburst, '  ']])(
    'retains a mixed body after %s when virtual roots are omitted (indent %j)', (header, indent) => {
      const text = [header, host, indent + 'password AAA ' + marker].join('\n');
      const original = parsedDocument(wlc, text);
      const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
      const copy = ConfigDocument.from({ roots, text, vendor: original.vendor });
      expect(copy.firstStatement()?.children[0]?.id).toBe(host);
      expect(SecretIndex.of(copy).maskedLine(2)).toBe(indent + 'password **** ****');
    },
  );

  test.each([entry, iburst])('a filtered copy after %s and exit retains uncertainty and masks password values', (header) => {
    const lines = [header, host, 'hostname wlc-2', 'exit', 'password AAA ' + marker];
    const original = parsedDocument(wlc, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.children.length));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 1, text: lines.slice(1).join('\n') });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');
    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedLine(4)).toBe('password **** ****');
  });

  test('incremental edits to the server and body agree with full parsing', () => {
    const parser = new IncrementalParser({ vendor: getVendor(wlc) });
    const lines = [entry, host, 'interface vlan 100', 'interface vlan 200'];
    const repeated = lines.toSpliced(2, 0, 'hostname wlc-2');
    const burst = repeated.with(0, iburst);
    const edits = [
      lines, repeated, burst, burst.with(0, iburst + ' extra'), burst,
      burst.toSpliced(3, 0, 'password AAA ' + marker), burst, repeated, repeated.with(0, entry + ' extra'), repeated,
      repeated.toSpliced(3, 0, 'password AAA ' + marker), repeated,
      lines.with(1, '  ' + host), lines, lines.toSpliced(2, 0, '  password ' + marker), lines,
    ];
    for (const [i, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, i + 1).roots).toEqual(parsedDocument(wlc, text).roots);
    }
  });
});
