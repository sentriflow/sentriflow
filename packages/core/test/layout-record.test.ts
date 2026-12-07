// packages/core/test/layout-record.test.ts
//
// The layout record: which statements the indentation reader placed by its
// knowledge of the vendor's blocks rather than by indentation (`placedBy`),
// and what a document says of its hierarchy as a whole.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument } from '../src/engine/document';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { VendorSchema } from '../src/parser/VendorSchema';
import { getVendor } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';

const FIXTURES = join(import.meta.dir, 'fixtures');
const IOS = getVendor('cisco-ios');
const NXOS = getVendor('cisco-nxos');

const read = (rel: string): string => readFileSync(join(FIXTURES, rel), 'utf8');

const documentOf = (text: string, vendor: VendorSchema): ConfigDocument => {
  const parser = new SchemaAwareParser({ vendor });
  return ConfigDocument.from({ roots: parser.parse(text), text, vendor, inputFormat: parser.getInputFormat() });
};

const placed = (doc: ConfigDocument): ConfigNode[] => doc.statements().filter((node) => node.placedBy !== undefined);

const find = (doc: ConfigDocument, id: string): ConfigNode => {
  const node = doc.statements().find((n) => n.id === id);
  if (!node) throw new Error(`no statement ${id}`);
  return node;
};

describe('layout record', () => {
  test('indented text has no schema placements', () => {
    const doc = documentOf(read('cisco-ios/security-hardening.txt'), IOS);
    expect(doc.inputFormat).toBe('indent');
    expect(placed(doc)).toEqual([]);
    expect(doc.hierarchy()).toBe('indentation');
    expect(doc.statements().some((node) => doc.uncertainTopLevel(node))).toBe(false);
  });

  test('flat text says where schema placed statements', () => {
    const doc = documentOf(read('cisco-ios/security-hardening-flat.txt'), IOS);
    expect(doc.hierarchy()).toBe('schema');
    const vty = doc.topLevel().filter((node) => node.id.startsWith('line vty'));
    expect(vty.length).toBe(2);
    for (const line of vty) {
      // the section itself is where indentation puts it
      expect(line.placedBy).toBeUndefined();
      expect(doc.uncertainTopLevel(line)).toBe(false);
      // the statements after it were kept in it by schema knowledge only: they may be top level
      expect(line.children.length).toBeGreaterThan(0);
      for (const child of line.children) {
        expect(child.placedBy).toBe('schema');
        expect(doc.uncertainTopLevel(child)).toBe(true);
      }
    }
    // a statement that only schema knowledge nests
    expect(find(doc, 'service password-encryption').placedBy).toBe('schema');
    expect(doc.uncertainTopLevel(find(doc, 'service password-encryption'))).toBe(true);
  });

  test('NX-OS flat vlan bodies are schema placements', () => {
    const doc = documentOf('vlan 10\nname X\nvlan 20\n', NXOS);
    const vlan = find(doc, 'vlan 10');
    expect(vlan.placedBy).toBeUndefined();
    expect(vlan.children.map((child) => [child.id, child.placedBy])).toEqual([['name X', 'schema']]);
    expect(doc.hierarchy()).toBe('schema');
  });

  test('a statement that left a section by schema knowledge may belong to it', () => {
    const doc = documentOf(
      [
        'hostname n1',
        'line vty',
        'exec-timeout 5',
        'password Sx4f8k2m9q1',
        'access-class A in',
        'interface Ethernet1/1',
        'description up',
        'logging server 192.0.2.1',
        'ip domain-name a.example',
        '',
      ].join('\n'),
      NXOS
    );
    // before any section, the parser had nothing to decide
    expect(find(doc, 'hostname n1').placedBy).toBeUndefined();
    expect(doc.uncertainTopLevel(find(doc, 'hostname n1'))).toBe(false);
    // `password` is not of the `line` body: it left the section, and may belong to it
    const password = find(doc, 'password Sx4f8k2m9q1');
    expect(doc.isTopLevel(password)).toBe(true);
    expect(password.placedBy).toBe('schema');
    expect(doc.uncertainTopLevel(password)).toBe(true);
    // the statement after it follows a top-level command, which indentation places alike
    expect(find(doc, 'access-class A in').placedBy).toBeUndefined();
    expect(doc.uncertainTopLevel(find(doc, 'access-class A in'))).toBe(false);
    // a statement that exists only at the top level (VendorSchema.topLevelStatements)
    const logging = find(doc, 'logging server 192.0.2.1');
    expect(doc.isTopLevel(logging)).toBe(true);
    expect(logging.placedBy).toBe('schema');
    expect(doc.uncertainTopLevel(logging)).toBe(true);
    expect(find(doc, 'description up').placedBy).toBe('schema');
    expect(find(doc, 'ip domain-name a.example').placedBy).toBeUndefined();
  });

  test('indented text with a flat body is mixed; a header alone ends where indentation says', () => {
    const doc = documentOf('interface Gi1\n description a\ninterface Gi2\nshutdown\nline vty 0 4\nexec-timeout 5 0\n', IOS);
    // `interface` has an indented body elsewhere, so the flat line is kept in it by that knowledge
    const shutdown = find(doc, 'shutdown');
    expect(doc.parentOf(shutdown)?.id).toBe('interface Gi2');
    expect(shutdown.placedBy).toBe('schema');
    expect(doc.uncertainTopLevel(shutdown)).toBe(true);
    expect(find(doc, 'description a').placedBy).toBeUndefined();
    expect(doc.uncertainTopLevel(find(doc, 'description a'))).toBe(false);
    // `line` never has an indented body here: its header is all of it, as indentation reads it
    const timeout = find(doc, 'exec-timeout 5 0');
    expect(doc.isTopLevel(timeout)).toBe(true);
    expect(timeout.placedBy).toBeUndefined();
    expect(doc.uncertainTopLevel(timeout)).toBe(false);
    expect(doc.hierarchy()).toBe('mixed');
  });

  test('braces are explicit', () => {
    for (const rel of ['juniper-junos/bgp-config.txt', 'juniper-junos/bgp-config-set.txt']) {
      const doc = documentOf(read(rel), getVendor('juniper-junos'));
      expect(['brace', 'set']).toContain(doc.inputFormat ?? '');
      expect(placed(doc)).toEqual([]);
      expect(doc.hierarchy()).toBe('explicit');
    }
  });

  test('a document built from nodes alone is read from its nodes', () => {
    const roots = new SchemaAwareParser({ vendor: NXOS }).parse('vlan 10\nname X\n');
    expect(ConfigDocument.of(roots).hierarchy()).toBe('schema');
    expect(ConfigDocument.of([]).hierarchy()).toBe('indentation');
    // a node that is not in the tree
    const outside = { ...(roots[0] as ConfigNode), placedBy: 'schema' as const };
    expect(ConfigDocument.of(roots).uncertainTopLevel(outside)).toBe(false);
  });

  test('the incremental parser gives the same placements', () => {
    const before = read('cisco-ios/security-hardening-flat.txt');
    const after = before.replace('exec-timeout 10 0', 'exec-timeout 12 0');
    expect(after).not.toBe(before);
    const parser = new IncrementalParser({ vendor: IOS });
    parser.parse('doc', before, 1);
    const ast = parser.parse('doc', after, 2);
    expect(parser.getLastStats()?.fullParse).toBe(false);
    const full = new SchemaAwareParser({ vendor: IOS }).parse(after);
    expect(ast).toEqual(full);
    expect(JSON.stringify(ast)).toBe(JSON.stringify(full));
    expect(JSON.stringify(ast)).toContain('"placedBy":"schema"');
  });

  test('the incremental parser keeps the placement of a statement after the section above the edit', () => {
    const lines = ['hostname n1', 'line vty', 'exec-timeout 5', 'password Sx4f8k2m9q1', 'access-class A in', 'interface Ethernet1/1', 'description up', ''];
    const before = lines.join('\n');
    const after = before.replace('access-class A in', 'access-class B in');
    const parser = new IncrementalParser({ vendor: NXOS });
    parser.parse('doc', before, 1);
    const ast = parser.parse('doc', after, 2);
    expect(parser.getLastStats()?.fullParse).toBe(false);
    const full = new SchemaAwareParser({ vendor: NXOS }).parse(after);
    expect(JSON.stringify(ast)).toBe(JSON.stringify(full));
  });
});
