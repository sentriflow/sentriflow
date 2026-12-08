// packages/core/test/lex-line.test.ts
// The line lexer: one word scanner from which `params` and `id` derive. Its
// answers are checked against the 0.16.0 scanners it replaces
// (test/helpers/scanners-0.16.0.ts), on every fixture line and on generated
// lines. One rule differs from 0.16.0: a quote right after a letter, digit,
// backslash or another such quote (`l'admin`, `19"`) is a character of its
// word, not the start of a quoted string. The 0.16.0 scanners are read with
// those quotes hidden (test/helpers/quote-in-word.ts); a line without one is
// compared with 0.16.0 as it is.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { lexLine, paramsOf, scanWords, type Word } from '../src/parser/lexLine';
import { parseParameters, sanitizeText } from '../src/parser/Sanitizer';
import { MAX_LINE_LENGTH } from '../src/constants';
import { isControlChar } from '../src/parser/controlChars';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { getVendor } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import * as core from '../src/index';
import * as old from './helpers/scanners-0.16.0';
import * as oracle from './helpers/quote-in-word';

const FIXTURES = join(import.meta.dir, 'fixtures');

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

const ALPHABET = [' ', '\t', '\n', '\r', '\u00A0', '\u3000', '"', "'", ';', '{', 'a', 'B', '-', '1', '\u0001', '\u0130'];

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

/** The masker's comparison form of a word: lower case, no quote characters, no trailing run of `;` and `{`. */
const tokenWord = (word: Word): string => {
  let text = word.text.toLowerCase().replace(/["']/g, '');
  let cut = text.length;
  while (cut > 0 && (text.charCodeAt(cut - 1) === 59 || text.charCodeAt(cut - 1) === 123)) cut--;
  text = text.slice(0, cut);
  return text;
};

/** The four characters JavaScript's `\s` matches that the masker never split on. */
const NO_LONGER_SPLIT = ['\u1680', '\u2028', '\u2029', '\uFEFF'];

/** Compares one line with the 0.16.0 scanners (in-word quotes hidden); returns the first difference, or ''. */
const differenceFromOld = (line: string): string => {
  const sanitized = sanitizeText(line);
  const lexed = lexLine(line);
  if (lexed.sanitized !== sanitized) return 'sanitized';
  const params = paramsOf(lexed.words);
  if (JSON.stringify(params) !== JSON.stringify(oracle.parseParameters(sanitized))) return 'params';
  // parseParameters reads its argument as given, sanitized or not
  if (JSON.stringify(parseParameters(sanitized)) !== JSON.stringify(oracle.parseParameters(sanitized))) return 'parseParameters';
  if (
    !NO_LONGER_SPLIT.some((ch) => line.includes(ch)) &&
    JSON.stringify(parseParameters(line)) !== JSON.stringify(oracle.parseParameters(line))
  ) {
    return 'parseParameters of the raw line';
  }
  if (lexed.id !== oracle.collapseStatementSpacing(sanitized)) return 'id';
  const words = scanWords(line).map((w) => ({ start: w.start, end: w.end, word: tokenWord(w), quoted: w.quoted }));
  if (JSON.stringify(words) !== JSON.stringify(oracle.tokenize(line))) return 'tokenize';
  const quoted = lexed.words.filter((w) => w.text !== '').map((w) => w.quoted);
  if (JSON.stringify(quoted) !== JSON.stringify(oracle.quotedParams(sanitized))) return 'quotedParams';
  return '';
};

/** How many of `lines` hold a quote that is a character of its word. */
const withQuoteInWord = (lines: readonly string[]): number => lines.filter((l) => oracle.hideQuotesInWords(l).hidden).length;

const differences = (lines: readonly string[]): string[] => {
  const out: string[] = [];
  for (const line of lines) {
    const what = differenceFromOld(line);
    if (what) out.push(`${what}: ${JSON.stringify(line)}`);
  }
  return out;
};

describe('lexLine equals the 0.16.0 scanners', () => {
  test('on every line of every fixture', () => {
    const lines = fixtureLines();
    expect(lines.length).toBeGreaterThan(10_000);
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('on 20,000 generated lines', () => {
    const lines = generatedLines(20_000, 0x5eed);
    expect(lines.some((l) => l.includes('"') && l.includes("'"))).toBe(true);
    expect(withQuoteInWord(lines)).toBeGreaterThan(1_000);
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('on every UTF-16 code unit, between words and at the end of an unclosed quote', () => {
    const lines: string[] = [];
    for (let c = 0; c <= 0xffff; c++) {
      const ch = String.fromCharCode(c);
      if (NO_LONGER_SPLIT.includes(ch)) continue;
      lines.push(`a${ch}b`, `"a${ch}`, `${ch}a ${ch}`);
    }
    expect(differences(lines).slice(0, 10)).toEqual([]);
  });

  test('the four characters still trim at the ends of a line', () => {
    for (const ch of NO_LONGER_SPLIT) {
      expect(
        differences([`${ch}a b${ch}`, `"a b${ch}`, `a "${ch}${ch}`, `\u0001${ch}a b`, `\u0001${ch}\u0001"a b ${ch}\u0001`])
      ).toEqual([]);
      expect(lexLine(`\u0001${ch}a b`).words).toEqual([
        { text: 'a', start: 2, end: 3, quoted: false },
        { text: 'b', start: 4, end: 5, quoted: false },
      ]);
    }
  });
});

describe('the four characters that no longer split', () => {
  for (const ch of NO_LONGER_SPLIT) {
    const name = `U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
    test(name, () => {
      const line = `a${ch}b`;
      expect(lexLine(line).words).toEqual([{ text: line, start: 0, end: 3, quoted: false }]);
      expect(parseParameters(line)).toEqual([line]);
      expect(old.parseParameters(line)).toEqual(['a', 'b']);
      // the masker's tokenizer never split there
      expect(old.tokenize(line).length).toBe(1);
    });
  }
});

describe('offsets index the raw line', () => {
  test('spaces, quotes and a control character', () => {
    const raw = '  ip  address "a  b"\u0001 x';
    const words = lexLine(raw).words;
    expect(words.map((w) => raw.slice(w.start, w.end))).toEqual(['ip', 'address', '"a  b"', 'x']);
    expect(words.map((w) => w.text)).toEqual(['ip', 'address', 'a  b', 'x']);
    expect(words.map((w) => w.quoted)).toEqual([false, false, true, false]);
    expect(lexLine(raw).sanitized).toBe('ip  address "a  b" x');
    expect(lexLine(raw).id).toBe('ip address "a  b" x');
  });

  test('a control character inside a word is skipped, not a separator', () => {
    const raw = '\u0001pass\u0007word\u000B x\u0001';
    expect(lexLine(raw).words).toEqual([
      { text: 'password', start: 1, end: 10, quoted: false },
      { text: 'x', start: 12, end: 13, quoted: false },
    ]);
  });

  test('a Unicode space separates words, and reads as a space inside quotes', () => {
    const raw = 'a\u00A0"b\u3000c"\u2003d';
    expect(lexLine(raw).words).toEqual([
      { text: 'a', start: 0, end: 1, quoted: false },
      { text: 'b c', start: 2, end: 7, quoted: true },
      { text: 'd', start: 8, end: 9, quoted: false },
    ]);
  });

  test('an unclosed quote ends where the trimmed line ends', () => {
    const raw = 'name "a b  \t';
    expect(lexLine(raw).words).toEqual([
      { text: 'name', start: 0, end: 4, quoted: false },
      { text: 'a b', start: 5, end: 9, quoted: true },
    ]);
    // scanWords reads the text as given, so the quote runs to its end
    expect(scanWords(raw)[1]).toEqual({ text: 'a b  \t', start: 5, end: 12, quoted: true });
  });

  test('a quote right after a letter or digit is a character of its word', () => {
    expect(scanWords('a"b c"d e')).toEqual([
      { text: 'a"b', start: 0, end: 3, quoted: false },
      { text: 'c"d', start: 4, end: 7, quoted: false },
      { text: 'e', start: 8, end: 9, quoted: false },
    ]);
    expect(scanWords("local-user l'admin password x").map((w) => w.text)).toEqual(['local-user', "l'admin", 'password', 'x']);
    expect(scanWords('rack 19" x').map((w) => w.text)).toEqual(['rack', '19"', 'x']);
    // a quote after it, or after a backslash, is one too
    expect(scanWords(String.raw`l''admin x a\"b c`).map((w) => w.text)).toEqual([`l''admin`, 'x', String.raw`a\"b`, 'c']);
  });

  test('a quote at the start of a word, after punctuation or after a closing quote opens a string', () => {
    expect(scanWords('name="a b" x').map((w) => w.text)).toEqual(['name=a b', 'x']);
    expect(scanWords('member ["a b"]').map((w) => w.text)).toEqual(['member', '[a b]']);
    expect(scanWords('{"k":"a b"}').map((w) => w.text)).toEqual(['{k:a b}']);
    expect(scanWords(`"a"'b c'`).map((w) => w.text)).toEqual(['ab c']);
  });

  test('the other quote character inside a quoted string is kept', () => {
    expect(scanWords(`"it's" 'say "hi"'`).map((w) => w.text)).toEqual([`it's`, 'say "hi"']);
  });

  test('case is kept', () => {
    expect(scanWords('Hostname R1').map((w) => w.text)).toEqual(['Hostname', 'R1']);
  });
});

describe('parseParameters reads its argument as given', () => {
  test('a vertical tab or form feed separates; another control character is part of the word', () => {
    expect(parseParameters('a\u000Bb')).toEqual(['a', 'b']);
    expect(parseParameters('a\u000Cb')).toEqual(['a', 'b']);
    expect(parseParameters('a\u0001b')).toEqual(['a\u0001b']);
    expect(parseParameters('x "a\u007F"')).toEqual(['x', 'a\u007F']);
  });

  test('an unclosed quote keeps its trailing spaces', () => {
    expect(parseParameters('desc "a b  ')).toEqual(['desc', 'a b  ']);
    expect(parseParameters('desc "a b\t\u00A0')).toEqual(['desc', 'a b\t\u00A0']);
  });

  test('a Unicode space inside quotes is kept, and separates outside them', () => {
    expect(parseParameters('desc "a\u00A0b"')).toEqual(['desc', 'a\u00A0b']);
    expect(parseParameters('a\u3000b\u2003c')).toEqual(['a', 'b', 'c']);
  });

  test('leading and trailing whitespace is not a parameter', () => {
    expect(parseParameters('  a b\u00A0')).toEqual(['a', 'b']);
  });

  test('a PAN-OS XML value cut at MAX_LINE_LENGTH keeps the space before the cut in its last parameter', () => {
    // the statement is cut inside the quoted value, just after a space
    const value = 'a'.repeat(16_351) + ' b   c d e f g h i j k l m n o p q r s t u v w x y z'.repeat(3);
    const text =
      '<config><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw1</hostname>' +
      `<login-banner>${value}</login-banner></system></deviceconfig></entry></devices></config>`;
    const nodes: ConfigNode[] = [];
    const walk = (list: readonly ConfigNode[]): void => {
      for (const node of list) {
        nodes.push(node);
        walk(node.children);
      }
    };
    walk(new SchemaAwareParser({ vendor: getVendor('paloalto-panos') }).parse(text));
    const banner = nodes.find((n) => n.params[0] === 'login-banner');
    const last = banner?.params[1] ?? '';
    // as at 0.16.0: 16,370 characters, ending in the space before the cut
    expect(last.length).toBe(16_370);
    expect(last.endsWith('g h i ')).toBe(true);
    expect(banner?.id.endsWith(' ')).toBe(true);
  });
});

describe('empty quotes are a word and not a parameter', () => {
  test('description ""', () => {
    const lexed = lexLine('description ""');
    expect(lexed.words).toEqual([
      { text: 'description', start: 0, end: 11, quoted: false },
      { text: '', start: 12, end: 14, quoted: true },
    ]);
    expect(paramsOf(lexed.words)).toEqual(['description']);
    expect(parseParameters('description ""')).toEqual(['description']);
  });
});

describe('a line over MAX_LINE_LENGTH is one parameter', () => {
  test('cut at the limit', () => {
    const line = 'a '.repeat(MAX_LINE_LENGTH);
    const params = parseParameters(line);
    expect(params).toEqual([line.slice(0, MAX_LINE_LENGTH)]);
  });

  test('a line at the limit is split', () => {
    const line = 'a '.repeat(MAX_LINE_LENGTH / 2 - 1) + 'ab';
    expect(line.length).toBe(MAX_LINE_LENGTH);
    expect(parseParameters(line).length).toBe(MAX_LINE_LENGTH / 2);
  });
});

describe('public API', () => {
  test('lexLine, scanWords and paramsOf are exported from the package entry', () => {
    expect(core.lexLine).toBe(lexLine);
    expect(core.scanWords).toBe(scanWords);
    expect(core.paramsOf).toBe(paramsOf);
  });
});

describe('a quote after a control character inside a surrogate pair', () => {
  const controls = Array.from({ length: 128 }, (_, c) => c).filter(isControlChar);
  const pairs = [0x10000, 0x1f600, 0x2f800].map((cp) => String.fromCodePoint(cp));

  test('id and words read a quote after a removed control character alike', () => {
    expect(controls.length).toBe(30);
    const out: string[] = [];
    let lines = 0;
    for (const control of controls) {
      const ctl = String.fromCharCode(control);
      for (const q of ['"', "'"]) {
        for (const pair of pairs) {
          const split = `${pair[0]}${ctl}${pair[1]}`;
          for (const raw of [
            `description x${split}${q}a b${q} c`,
            `${split}${q}a b${q} c`,
            `x ${split}${q}a b`,
            `x${split}${ctl}${q}a b${q}`,
            `"${split}"${q}a b${q}`,
          ]) {
            lines++;
            const lexed = lexLine(raw);
            const fromWords = paramsOf(lexed.words);
            const fromId = paramsOf(scanWords(lexed.id));
            if (JSON.stringify(fromWords) !== JSON.stringify(fromId)) out.push(JSON.stringify(raw));
          }
        }
      }
    }
    expect(lines).toBe(30 * 2 * 3 * 5);
    expect(out.slice(0, 10)).toEqual([]);
  });

  test('a control character between the halves of a surrogate pair before a quote', () => {
    const raw = 'description x\ud800\u0001\udc00"a b" c';
    expect(paramsOf(lexLine(raw).words)).toEqual(['description', 'x\u{10000}"a', 'b"', 'c']);
    expect(paramsOf(scanWords(lexLine(raw).id))).toEqual(['description', 'x\u{10000}"a', 'b"', 'c']);
  });
});
