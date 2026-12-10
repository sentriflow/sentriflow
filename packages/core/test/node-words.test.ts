// packages/core/test/node-words.test.ts
// Every statement carries the words of its line (ConfigNode.words), from the
// one lexer that also gives its id and params.

import { describe, expect, test } from 'bun:test';
import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { collapseSpacing, lexLine, paramsOf, scanParameters, type Word } from '../src/parser/lexLine';
import { getAvailableVendors, getVendor } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import { compareAstStructure } from './helpers/ast-compare';

const FIXTURES = join(import.meta.dir, 'fixtures');
const SRC = join(import.meta.dir, '..', 'src');
const VENDORS = getAvailableVendors();

/** Every fixture under the directory of its vendor, sorted. */
const fixtureFiles = (): string[] =>
  [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })]
    .filter((rel) => VENDORS.includes(rel.split('/')[0] ?? ''))
    .sort();

const readFixture = (rel: string): string => readFileSync(join(FIXTURES, rel), 'utf8');

const walk = (nodes: readonly ConfigNode[], visit: (node: ConfigNode) => void): void => {
  for (const node of nodes) {
    visit(node);
    walk(node.children, visit);
  }
};

/**
 * Whether `words` and `id` are what the lexer reads in `text` at those offsets: the text from the first
 * word's start to the last word's end, lexed again, gives the same words (text, quoted, offsets) and id.
 */
const relexes = (text: string, words: readonly Word[], id: string): boolean => {
  const first = words[0];
  const last = words.at(-1);
  if (!first || !last) return id === '';
  if (last.end > text.length) return false;
  const lexed = lexLine(text.slice(first.start, last.end));
  const shifted = lexed.words.map((w) => ({ ...w, start: w.start + first.start, end: w.end + first.start }));
  return lexed.id === id && JSON.stringify(shifted) === JSON.stringify(words);
};

/**
 * sha256 of the sorted `[fixture, tree hash]` pairs of fixtures-tree-hashes.json
 * as the block-dispatch change recorded it. Word, free-text, placement
 * and lexical-scope records were added later and are left out.
 */
const TREES_WITHOUT_WORDS = '39e67f548ca60c9922d4e92771d735185ca6496db66fcd1378371351e27e8a48';

const hashWithoutWords = (ast: ConfigNode[]): string =>
  createHash('sha256')
    .update(JSON.stringify(ast, (key, value: unknown) => (
      key === 'words' || key === 'block' || key === 'placedBy' || key === 'lexicalScope' ? undefined : value
    )))
    .digest('hex');

describe('ConfigNode.words', () => {
  test('words are on every node of every fixture', () => {
    let checked = 0;
    for (const rel of fixtureFiles()) {
      const parser = new SchemaAwareParser({ vendor: getVendor(rel.split('/')[0] ?? '') });
      const ast = parser.parse(readFixture(rel));
      const format = parser.getInputFormat();
      walk(ast, (node) => {
        if (node.type === 'virtual_root') {
          expect(node.words).toEqual([{ text: 'virtual_root', start: 0, end: 12, quoted: false }]);
          return;
        }
        if (JSON.stringify(paramsOf(node.words)) !== JSON.stringify(node.params)) {
          throw new Error(`${rel} line ${node.loc.startLine}: params are not the words`);
        }
        // indentation, brace and full-path input: offsets index rawText (its first line); set and XML:
        // rawText (a line kept as written) or exactly the words of id (a statement rebuilt from the input)
        const line = node.rawText.split('\n')[0] ?? '';
        const ok =
          relexes(line, node.words, node.id) ||
          ((format === 'set' || format === 'xml') && JSON.stringify(scanParameters(node.id)) === JSON.stringify(node.words));
        if (!ok) throw new Error(`${rel} line ${node.loc.startLine}: words do not index the node's text`);
        checked++;
      });
    }
    expect(checked).toBeGreaterThan(5000);
  });

  test('words index the line as written: indentation, control characters, brace statements', () => {
    const ios = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse('interface Gi1\n  des\x07cription  "a  b"\n');
    const description = ios[0]?.children[0];
    expect(description?.words).toEqual([
      { text: 'description', start: 2, end: 14, quoted: false },
      { text: 'a  b', start: 16, end: 22, quoted: true },
    ]);
    const junos = new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(
      'system {\n    host-name r\x011; domain-name "example net";\n}\n'
    );
    const [hostName, domain] = junos[0]?.children ?? [];
    expect(hostName?.words.map((w) => [w.text, w.start, w.end])).toEqual([
      ['host-name', 4, 13],
      ['r1', 14, 17],
    ]);
    expect(domain?.words.map((w) => [w.text, w.start, w.end, w.quoted])).toEqual([
      ['domain-name', 19, 30, false],
      ['example net', 31, 44, true],
    ]);
    expect(domain?.rawText.slice(31, 44)).toBe('"example net"');
    // a control character right after a word is not part of it; DEL is a control character
    const brace = (line: string): ConfigNode | undefined =>
      new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(`system {\n    ${line}\n}\n`)[0]?.children[0];
    expect(brace('host-name r1\x01;')?.words.map((w) => [w.text, w.start, w.end])).toEqual([
      ['host-name', 4, 13],
      ['r1', 14, 16],
    ]);
    expect(brace('a\x7fb c;')?.words.map((w) => [w.text, w.start, w.end])).toEqual([
      ['ab', 4, 7],
      ['c', 8, 9],
    ]);
  });

  test('a statement rebuilt from set or XML input has the words of its id, read as 0.16.0 read params', () => {
    const rebuilt = (vendor: string, text: string): ConfigNode[] => {
      const nodes: ConfigNode[] = [];
      walk(new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text), (n) => {
        if (n.type !== 'virtual_root') nodes.push(n);
      });
      return nodes;
    };
    const cases: Array<[string, string]> = [
      ['paloalto-panos', 'set address ADD"a  b"R1 ip-netmask 192.0.2.10\n'],
      ['juniper-junos', 'set system login message abc"x  y"\n'],
      [
        'paloalto-panos',
        '<config><devices><entry name="localhost.localdomain"><deviceconfig><system>' +
          `<login-banner>it's "x"  y</login-banner></system></deviceconfig></entry></devices></config>`,
      ],
      // an element name that starts with a character the lexer would trim is kept as written
      ['paloalto-panos', '<?xml version="1.0"?>\r\n<\u1680/config>\r\n "unclosed\n'],
    ];
    for (const [vendor, text] of cases) {
      const nodes = rebuilt(vendor, text);
      expect(nodes.length).toBeGreaterThan(0);
      for (const node of nodes) {
        expect(node.words).toEqual(scanParameters(node.id));
        for (const w of node.words) expect(node.id.slice(w.start, w.end).replace(/["']/g, '')).toBe(w.text.replace(/["']/g, ''));
      }
    }
    const xml = rebuilt('paloalto-panos', cases[3]?.[1] ?? '');
    expect(xml.some((n) => n.id.startsWith('\u1680'))).toBe(true);
    expect(xml.every((n) => n.id === collapseSpacing(n.id))).toBe(true);
  });

  test('id and params are what 0.16.0 gave', () => {
    const pairs = fixtureFiles().map((rel) => [
      rel,
      hashWithoutWords(new SchemaAwareParser({ vendor: getVendor(rel.split('/')[0] ?? '') }).parse(readFixture(rel))),
    ]);
    expect(createHash('sha256').update(JSON.stringify(pairs)).digest('hex')).toBe(TREES_WITHOUT_WORDS);
  });

  test("a free-text block's words are its first line's", () => {
    const text = 'banner motd ^C\nAuthorized "access" only\n^C\nhostname R1\n';
    const [banner] = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse(text);
    expect(banner?.rawText.split('\n')).toHaveLength(3);
    expect(banner?.words).toEqual(lexLine('banner motd ^C').words);
    expect(banner?.params).toEqual(['banner', 'motd', '^C']);
  });

  test('incremental edits keep words: the tree comparison reads them', () => {
    const parse = (text: string): ConfigNode[] => new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse(text);
    const a = parse('interface Gi1\n description "a b"\n');
    const b = parse('interface Gi1\n description "a b"\n');
    expect(compareAstStructure(a, b).equivalent).toBe(true);
    const child = b[0]?.children[0];
    if (!child) throw new Error('no child');
    child.words = child.words.map((w) => ({ ...w, quoted: false }));
    expect(compareAstStructure(a, b).differences.map((d) => d.field)).toEqual(['words']);
  });

  test('the parser has one scanner', () => {
    const parser = readFileSync(join(SRC, 'parser', 'SchemaAwareParser.ts'), 'utf8');
    expect(parser).not.toMatch(/\bparseParameters\b/);
    expect(parser).not.toMatch(/\bcollapseStatementSpacing\b/);
    expect(readFileSync(join(SRC, 'parser', 'Sanitizer.ts'), 'utf8')).not.toMatch(/export function collapseStatementSpacing/);
    expect(readFileSync(join(SRC, 'index.ts'), 'utf8')).not.toMatch(/\bcollapseStatementSpacing\b/);
    const storage = readFileSync(join(import.meta.dir, '..', '..', 'rules-default', 'src', 'common', 'secret-storage.ts'), 'utf8');
    expect(storage).not.toMatch(/\bquotedParams\b/);
  });
});
