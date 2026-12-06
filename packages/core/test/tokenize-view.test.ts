// packages/core/test/tokenize-view.test.ts
// The masker's tokenizer is a view of the line lexer: its words are the words
// of `scanWords`, in the masker's comparison form. Its answers are checked
// against the 0.16.0 tokenizer (test/helpers/scanners-0.16.0.ts) on every
// fixture line and on generated lines, so masking is unchanged (decision 0014).

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { tokenize } from '../src/engine/secretMask';
import * as old from './helpers/scanners-0.16.0';

const FIXTURES = join(import.meta.dir, 'fixtures');
const SECRET_MASK_SOURCE = join(import.meta.dir, '..', 'src', 'engine', 'secretMask.ts');

const filesUnder = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });

/** Every line of every fixture, split on line feeds only so a carriage return stays in the line. */
const fixtureLines = (): string[] => filesUnder(FIXTURES).flatMap((path) => readFileSync(path, 'utf8').split('\n'));

/** Seeded generator (mulberry32), so a failure reproduces. */
const random = (seed: number): (() => number) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

/** The alphabet of the lexer's generator, with the characters whose lower case reads its neighbours (capital sigma) or changes length (U+0130). */
const ALPHABET = [
  ' ', '\t', '\n', '\r', '\v', '\f', '\u00A0', '\u3000', '\u1680', '\u2028', '\uFEFF',
  '"', "'", ';', '{', 'a', 'B', '-', '1', '\u0001', '\u0130',
  '\u03A3', '\u03A3', '\u03C3', '\u0391', '\u0301', '.', ':',
];

const generatedLines = (count: number, seed: number): string[] => {
  const next = random(seed);
  const lines: string[] = [];
  for (let n = 0; n < count; n++) {
    const length = Math.floor(next() * 24);
    let line = '';
    for (let i = 0; i < length; i++) line += ALPHABET[Math.floor(next() * ALPHABET.length)];
    lines.push(line);
  }
  return lines;
};

const differences = (lines: readonly string[]): string[] => {
  const out: string[] = [];
  for (const line of lines) {
    if (JSON.stringify(tokenize(line)) !== JSON.stringify(old.tokenize(line))) out.push(JSON.stringify(line));
  }
  return out;
};

/** The source of `tokenize` and of the functions it calls in the module. */
const tokenizeSource = (): { module: string; body: string } => {
  const module = readFileSync(SECRET_MASK_SOURCE, 'utf8');
  const from = module.indexOf('export const tokenize = ');
  const to = module.indexOf('\n// ----', from);
  return { module, body: from < 0 || to < 0 ? '' : module.slice(from, to) };
};

describe('tokenize is the lexer\'s scan', () => {
  test('secretMask.ts calls scanWords and holds no scanning loop of its own in tokenize', () => {
    const { module, body } = tokenizeSource();
    expect(/import \{[^}]*\bscanWords\b[^}]*\} from '\.\.\/parser\/lexLine'/.test(module)).toBe(true);
    expect(body).not.toBe('');
    expect(body).toContain('scanWords(line)');
    // the words are found by the lexer: no loop over the line's characters
    expect(body).not.toMatch(/for \(let i = 0; i < line\.length/);
    expect(body).not.toMatch(/line\.charCodeAt/);
    expect(body).not.toMatch(/\bquote = /);
  });
});

describe('tokenize equals the 0.16.0 tokenizer', () => {
  test('on every line of every fixture', () => {
    const lines = fixtureLines();
    expect(lines.length).toBeGreaterThan(10_000);
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('on 40,000 generated lines', () => {
    const lines = generatedLines(40_000, 0x70c3);
    expect(lines.some((l) => l.includes('"') && l.includes('\u03A3'))).toBe(true);
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('on every UTF-16 code unit, inside and around quoted words', () => {
    const lines: string[] = [];
    for (let c = 0; c <= 0xffff; c++) {
      const ch = String.fromCharCode(c);
      lines.push(`a${ch}b`, `"a${ch}`, `${ch}a ${ch}`, `A"${ch}"B`, `"x${ch}"y${ch};`, `\u03A3"${ch}"`);
    }
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('a capital sigma lowers as written, its quotes included', () => {
    // a `"` after a sigma makes it final (`\u03C2`) in the line as written; without the quote it is not
    const cases = ['\u0391\u03A3"\u0392"', '"\u0392"\u03A3', `'\u0391\u03A3'"\u0392"`, 'key \u0391\u03A3"\u0392 \u0393"', '\u03A3"\u03A3"\u03A3'];
    for (const line of cases) expect(tokenize(line)).toEqual(old.tokenize(line));
    expect(tokenize('\u0391\u03A3"\u0392"')[0]?.word).toBe('\u03B1\u03C2\u03B2');
  });

  test('U+0130 lowers to two characters, as in 0.16.0', () => {
    const line = 'P\u0130N "\u0130" x';
    expect(tokenize(line)).toEqual(old.tokenize(line));
    expect(tokenize(line)[0]?.word).toBe('pi\u0307n');
  });

  test('the other quote character inside a quoted word is removed', () => {
    const line = `"it's" 'say "hi"' a"b'c"d`;
    expect(tokenize(line)).toEqual(old.tokenize(line));
    expect(tokenize(line).map((t) => t.word)).toEqual(['its', 'say hi', 'abcd']);
  });

  test('a trailing run of ; and { is cut, and a word of only those is empty', () => {
    const line = 'a;{; ;;; {"x;"; "" \'\'';
    expect(tokenize(line)).toEqual(old.tokenize(line));
    expect(tokenize(line).map((t) => t.word)).toEqual(['a', '', '{x', '', '']);
  });

  test('a 16 KiB run of ;', () => {
    const run = ';'.repeat(16 * 1024);
    for (const line of [run, `${run}x;`, `hostname ${run}x;`, `"${run}`, `key ${run}`]) {
      expect(tokenize(line)).toEqual(old.tokenize(line));
    }
  });
});
