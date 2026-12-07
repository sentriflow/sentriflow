// packages/core/test/line-table.test.ts
//
// The line table of a document: what each line of the text is, read from the
// tree the parser built, the text and the vendor's comment patterns.

import { describe, expect, test } from 'bun:test';
import { Glob } from 'bun';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument } from '../src/engine/document';
import { freeTextOf } from '../src/parser/freeText';
import type { LineKind } from '../src/parser/lines';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { VendorSchema } from '../src/parser/VendorSchema';
import { getAvailableVendors, getVendor } from '../src/parser/vendors';
import { CiscoIOSSchema } from '../src/parser/vendors/cisco-ios';
import { RuleSet, scan } from '../src/scan';
import type { ConfigNode } from '../src/types/ConfigNode';

const FIXTURES = join(import.meta.dir, 'fixtures');
const VENDORS = getAvailableVendors();

/** Every fixture whose vendor its path names: `<vendor>/<file>` and `sanitize/planted/<vendor>.txt`. */
const fixtures = (): Array<{ rel: string; vendor: VendorSchema }> => {
  const out: Array<{ rel: string; vendor: VendorSchema }> = [];
  for (const rel of [...new Glob('**/*').scanSync({ cwd: FIXTURES, onlyFiles: true })].sort()) {
    const parts = rel.split('/');
    const id = parts.length === 2 ? parts[0] : parts.length === 3 && parts[0] === 'sanitize' ? parts[2]?.replace(/\.txt$/, '') : undefined;
    if (id && VENDORS.includes(id)) out.push({ rel, vendor: getVendor(id) });
  }
  return out;
};

const documentOf = (text: string, vendor: VendorSchema = CiscoIOSSchema, startLine = 0): ConfigDocument => {
  const parser = new SchemaAwareParser({ vendor, startLine });
  return ConfigDocument.from({ roots: parser.parse(text), text, vendor, inputFormat: parser.getInputFormat(), startLine });
};

const nodes = (roots: readonly ConfigNode[]): ConfigNode[] => roots.flatMap((n) => [n, ...nodes(n.children)]);

const kinds = (doc: ConfigDocument): LineKind[] => {
  const table = doc.lineTable();
  if (!table) throw new Error('no line table');
  return Array.from({ length: table.count }, (_, i) => table.kind(table.first + i));
};

describe('line table', () => {
  test('every line has one kind and statement lines are where nodes start', () => {
    const files = fixtures();
    expect(files.length).toBeGreaterThan(100);
    for (const { rel, vendor } of files) {
      const doc = documentOf(readFileSync(join(FIXTURES, rel), 'utf8'), vendor);
      const table = doc.lineTable();
      if (!table) throw new Error(`${rel}: no line table`);
      expect(table.count).toBe(doc.lines().length);
      const starts = new Map<number, ConfigNode>();
      for (const node of nodes(doc.roots)) {
        if (node.type !== 'virtual_root' && node.type !== 'comment' && !starts.has(node.loc.startLine)) starts.set(node.loc.startLine, node);
      }
      // a statement joined from several lines continues on the lines after its first, up to lastLine
      for (const node of nodes(doc.roots)) {
        if (node.type === 'virtual_root' || node.type === 'comment' || node.lastLine === undefined) continue;
        expect(node.lastLine).toBeGreaterThan(node.loc.startLine);
        for (let l = node.loc.startLine + 1; l <= node.lastLine; l++) if (!starts.has(l)) starts.set(l, node);
      }
      const seen = new Set<number>();
      for (const kind of ['blank', 'comment', 'statement', 'free-text', 'other'] as const) {
        for (const line of table.linesOf(kind)) {
          if (seen.has(line)) throw new Error(`${rel} line ${line}: two kinds`);
          seen.add(line);
          if (table.kind(line) !== kind) throw new Error(`${rel} line ${line}: linesOf and kind disagree`);
        }
      }
      expect(seen.size).toBe(table.count);
      for (let line = 0; line < table.count; line++) {
        if ((table.kind(line) === 'statement') !== starts.has(line)) throw new Error(`${rel} line ${line}: statement kind and node starts disagree`);
        if (table.statementAt(line) !== starts.get(line)) throw new Error(`${rel} line ${line}: statementAt is not the first node there`);
      }
    }
  });

  test('blocks hold the lines 0.18.0 inferred from node shape', () => {
    let blocks = 0;
    for (const { rel, vendor } of fixtures()) {
      const doc = documentOf(readFileSync(join(FIXTURES, rel), 'utf8'), vendor);
      const table = doc.lineTable();
      if (!table) throw new Error(`${rel}: no line table`);
      // the rule of suppressions/inline.ts at 0.18.0: a childless node over several lines is free text
      const inferred = new Set<number>();
      for (const node of nodes(doc.roots)) {
        if (node.children.length === 0 && node.loc.endLine > node.loc.startLine) {
          for (let l = node.loc.startLine; l <= node.loc.endLine; l++) inferred.add(l);
        }
      }
      const recorded = new Set<number>();
      for (let line = 0; line < table.count; line++) {
        const node = table.blockAt(line);
        if (node && node.loc.endLine > node.loc.startLine) recorded.add(line);
      }
      expect([...recorded].sort((a, b) => a - b)).toEqual([...inferred].sort((a, b) => a - b));
      blocks += recorded.size;
    }
    expect(blocks).toBeGreaterThan(20);
  });

  test('an unterminated block never removes a line from the statements', () => {
    const doc = documentOf('banner motd ^C Welcome\nhostname r1\ninterface Gi0/1\n shutdown\n');
    const banner = doc.roots.flatMap((n) => [n, ...n.children]).find((n) => n.id.startsWith('banner'));
    expect(banner?.block).toMatchObject({ end: 'delimiter', delimiter: '^C', terminated: false, guessed: false });
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 0 });
    expect(kinds(doc)).toEqual(['statement', 'statement', 'statement', 'statement', 'blank']);
    expect(doc.lineTable()?.blockAt(1)).toBeUndefined();
  });

  test("a guessed banner's lines are statements and free text", () => {
    const text = 'banner login ^C\nAuthorized access only\nAll activity is logged\nhostname r1\n';
    const doc = documentOf(text);
    const table = doc.lineTable();
    const banner = table?.statementAt(0);
    expect(banner?.block).toMatchObject({ delimiter: '^C', terminated: false, guessed: true });
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 2 });
    // every line of the guessed text starts a node: statements, inside the block
    expect(kinds(doc)).toEqual(['statement', 'statement', 'statement', 'statement', 'blank']);
    expect([0, 1, 2].map((l) => table?.blockAt(l))).toEqual([banner, banner, banner]);
    expect(table?.blockAt(3)).toBeUndefined();
    expect(banner && freeTextOf(banner)).toBe('Authorized access only\nAll activity is logged');
  });

  test('free text, blank, comment and other lines', () => {
    const text = '!\nbanner motd ^C\nWelcome\n\n! not a comment\n^C\ninterface Gi0/1\n shutdown\n';
    const doc = documentOf(text);
    expect(kinds(doc)).toEqual(['comment', 'statement', 'free-text', 'free-text', 'free-text', 'free-text', 'statement', 'statement', 'blank']);
    expect(doc.lineTable()?.linesOf('free-text')).toEqual([2, 3, 4, 5]);
    // a closing brace starts no node
    const junos = documentOf('system {\n    host-name r1;\n}\n', getVendor('juniper-junos'));
    expect(kinds(junos)).toEqual(['statement', 'statement', 'other', 'blank']);
  });

  test('a value quoted over several lines is one statement, its lines too, whatever they start with', () => {
    const cases: Array<[string, string]> = [
      ['paloalto-panos', 'set deviceconfig system hostname fw1\nset deviceconfig system login-banner "Line one\n# sentriflow-disable PAN-X\nLine three"\nset deviceconfig system timezone UTC\n'],
      ['juniper-junos', 'set system host-name r1\nset system login message "Line one\n# sentriflow-disable JUN-X\nLine three"\nset system time-zone UTC\n'],
    ];
    for (const [id, text] of cases) {
      const doc = documentOf(text, getVendor(id));
      expect(doc.inputFormat).toBe('set');
      const table = doc.lineTable();
      // the line after the first belongs to the statement the value is joined into
      const banner = table?.statementAt(2);
      // the parser joins the value: one statement, numbered by its first line, with no block
      expect(banner?.id).toContain('Line one\n# sentriflow-disable');
      expect(banner?.loc).toEqual({ startLine: 1, endLine: 1 });
      expect(banner?.block).toBeUndefined();
      expect(table?.statementAt(1)).toBeDefined();
      expect(table?.statementAt(3)).toBe(banner);
      expect(kinds(doc)).toEqual(['statement', 'statement', 'statement', 'statement', 'statement', 'blank']);
      expect(table?.statementAt(4)?.id).toContain('UTC');
    }
  });

  test('a value written over several lines in XML is one statement, its lines too', () => {
    const text = '<config><devices><entry name="d"><deviceconfig><system>\n<login-banner>Line one\n# sentriflow-disable PAN-X\nLine three</login-banner>\n<timezone>UTC</timezone>\n</system></deviceconfig></entry></devices></config>\n';
    const doc = documentOf(text, getVendor('paloalto-panos'));
    expect(doc.inputFormat).toBe('xml');
    const table = doc.lineTable();
    const banner = table?.statementAt(1);
    expect(banner?.id).toStartWith('login-banner');
    expect(banner?.loc).toEqual({ startLine: 1, endLine: 1 });
    expect(banner?.lastLine).toBe(3);
    expect([2, 3].map((l) => table?.statementAt(l))).toEqual([banner, banner]);
    expect(kinds(doc)).toEqual(['statement', 'statement', 'statement', 'statement', 'statement', 'other', 'blank']);
    // a statement on one line has none, and nor have the sections around it
    expect(table?.statementAt(4)?.lastLine).toBeUndefined();
    expect(table?.statementAt(0)?.lastLine).toBeUndefined();
    // a value on its own line between the tags ends on that line
    const own = documentOf('<config><devices><entry name="d"><deviceconfig><system><login-banner>\nLine one\n</login-banner></system></deviceconfig></entry></devices></config>\n', getVendor('paloalto-panos'));
    expect(nodes(own.roots).find((n) => n.id.startsWith('login-banner'))?.lastLine).toBe(1);
  });

  test('the set reader records the last line of a joined value', () => {
    const doc = documentOf('set system host-name r1\nset system login message "Line one\nLine two\nLine three"\n', getVendor('juniper-junos'));
    const message = nodes(doc.roots).find((n) => n.id.includes('message'));
    expect(message?.loc).toEqual({ startLine: 1, endLine: 1 });
    expect(message?.lastLine).toBe(3);
    expect(nodes(doc.roots).filter((n) => n.lastLine !== undefined)).toEqual(message ? [message] : []);
    // numbered as loc numbers lines
    const snippet = documentOf('set system login message "Line one\nLine two"\n', getVendor('juniper-junos'), 40);
    expect(nodes(snippet.roots).find((n) => n.id.includes('message'))?.lastLine).toBe(41);
    expect(snippet.lineTable()?.kind(41)).toBe('statement');
  });

  test('a document without text has no line table', () => {
    const roots = new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse('hostname r1\n');
    expect(ConfigDocument.of(roots).lineTable()).toBeUndefined();
    // nor without a vendor
    const other = new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse('hostname r1\n');
    expect(ConfigDocument.from({ roots: other, text: 'hostname r1\n' }).lineTable()).toBeUndefined();
  });

  test("a snippet's table counts from startLine", () => {
    const text = 'banner motd ^C\nHello\n^C\nhostname r1';
    const doc = documentOf(text, CiscoIOSSchema, 40);
    expect(doc.startLine).toBe(40);
    const table = doc.lineTable();
    expect(table?.first).toBe(40);
    expect(table?.count).toBe(4);
    expect(table?.kind(40)).toBe('statement');
    expect(table?.statementAt(40)?.id).toBe('banner motd ^C');
    expect([41, 42, 43].map((l) => table?.kind(l))).toEqual(['free-text', 'free-text', 'statement']);
    expect(table?.blockAt(42)).toBe(table?.statementAt(40));
    expect(() => table?.kind(39)).toThrow(RangeError);
    expect(() => table?.kind(44)).toThrow(RangeError);
    // scan() passes its startLine on to the document
    const scanned = scan(text, { vendor: CiscoIOSSchema, startLine: 40, rules: new RuleSet([]) });
    expect(scanned.document?.startLine).toBe(40);
    expect(scanned.document?.lineTable()?.kind(41)).toBe('free-text');
    // a whole document counts from 0
    expect(documentOf(text).lineTable()?.first).toBe(0);
  });
});
