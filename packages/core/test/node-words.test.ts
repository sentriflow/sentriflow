// packages/core/test/node-words.test.ts
// Every statement carries the words of its line (ConfigNode.words), from the
// one lexer that also gives its id and params.

import { describe, expect, test } from 'bun:test';
import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { lexLine, paramsOf } from '../src/parser/lexLine';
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

/** A word as it reads: control characters dropped, Unicode spaces as a space, quote characters removed. */
const plain = (text: string): string =>
  text
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, ' ')
    .replace(/["']/g, '');

/**
 * sha256 of the sorted `[fixture, tree hash]` pairs of fixtures-tree-hashes.json
 * as the block-dispatch change recorded it, before nodes had words.
 */
const TREES_WITHOUT_WORDS = '39e67f548ca60c9922d4e92771d735185ca6496db66fcd1378371351e27e8a48';

const hashWithoutWords = (ast: ConfigNode[]): string =>
  createHash('sha256')
    .update(JSON.stringify(ast, (key, value: unknown) => (key === 'words' ? undefined : value)))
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
        // indentation and brace input: offsets index rawText; set and XML: rawText (a line kept as
        // written) or id (a statement rebuilt from the input)
        const texts = format === 'indent' || format === 'brace' || format === 'flat' ? [node.rawText] : [node.rawText, node.id];
        const read = (text: string): boolean => node.words.every((w) => plain(text.slice(w.start, w.end)) === plain(w.text));
        if (!texts.some(read)) throw new Error(`${rel} line ${node.loc.startLine}: words do not index the node's text`);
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
