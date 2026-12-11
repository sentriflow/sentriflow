import { describe, expect, test } from 'bun:test';
import { ConfigDocument, getVendor, SecretIndex } from '../src';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { parsedDocument } from './helpers/every-path';

const ios = 'cisco-ios';
const view = 'snmp-server view SAFE iso included';
const names = ['hostname leaf-1', 'HOSTNAME leaf-2'];
const marker = 'example-view-value';

describe('IOS hostnames after an SNMP view', () => {
  test.each([view, 'SNMP-SERVER\tVIEW ops-read 1.3.6.1 excluded'])(
    'groups flat names after %s in source order', (header) => {
      const doc = parsedDocument(ios, [header, ...names, 'interface Ethernet1'].join('\r\n'));
      expect(doc.roots[0]).toMatchObject({ type: 'section', children: [] });
      expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', loc: { startLine: 1, endLine: 2 } });
      expect(doc.roots[1]?.children.map((node) => node.id)).toEqual(names);
      expect(doc.topLevel().slice(1).map((node) => node.id)).toEqual([...names, 'interface Ethernet1']);
    },
  );

  test.each([
    'snmp-server view SAFE',
    'snmp-server view SAFE iso',
    'snmp-server view SAFE iso include',
    'snmp-server view SAFE iso included extra',
  ])('keeps the body of an incomplete or unrecognized view %s', (header) => {
    const doc = parsedDocument(ios, [header, ...names].join('\n'));
    expect(doc.firstStatement()?.children.map((node) => node.id)).toEqual(names);
  });

  test.each([' hostname leaf-3', 'hostname leaf 3', 'description test'])(
    'keeps a mixed body ending in %s attached', (last) => {
      const doc = parsedDocument(ios, [view, ...names, last].join('\n'));
      expect(doc.roots).toHaveLength(1);
      expect(doc.firstStatement()?.children[0]?.id).toBe(names[0]);
    },
  );

  test.each(['password AAA ', '  password AAA '])('keeps %s masked on a copied section', (prefix) => {
    const text = [view, ...names, prefix + marker].join('\n');
    const original = parsedDocument(ios, text);
    const roots = structuredClone(original.roots.filter((node) => node.type === 'section'));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, text });
    expect(copy.firstStatement()?.children[0]?.id).toBe(names[0]);
    expect(SecretIndex.of(copy).maskedLine(3)).not.toContain(marker);
    const excerpt = ConfigDocument.from({ roots: structuredClone(roots), vendor: original.vendor });
    const header = excerpt.firstStatement();
    if (!header) throw new Error('missing SNMP view');
    const finding = SecretIndex.of(excerpt).maskResult({
      ruleId: 'T-VIEW', passed: false, level: 'warning', nodeId: header.id, loc: header.loc,
      message: 'Review "' + marker + '"',
    }, header);
    expect(finding.message).toBe('Review "****"');
  });

  test.each([true, false])('retains uncertainty after exit in a clipped copy (vendor supplied: %s)', (supplied) => {
    const lines = [view, ...names, 'exit', 'password AAA ' + marker];
    const original = parsedDocument(ios, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.type === 'virtual_root'));
    const copy = ConfigDocument.from({
      roots, ...(supplied ? { vendor: original.vendor } : {}), startLine: 1, text: lines.slice(1).join('\n'),
    });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password after exit');
    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedLine(4)).toBe('password **** ****');
  });

  test('incremental edits between single, repeated and mixed bodies match full parses', () => {
    const parser = new IncrementalParser({ vendor: getVendor(ios) });
    const single = names.slice(0, 1);
    const edits = [single, names, [...names, 'password AAA ' + marker], names, single, ['password all'], single];
    for (const [index, body] of edits.entries()) {
      const text = [view, ...body, 'interface Ethernet1', 'interface Ethernet2'].join('\n');
      expect(parser.parseDocument('view', text, index + 1).roots).toEqual(parsedDocument(ios, text).roots);
    }
  });
});
