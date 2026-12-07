// packages/core/test/tokenize-view.test.ts
// The masker's tokenizer is a view of the line lexer: its words are the words
// of `scanWords`, in the masker's comparison form. Its answers are checked
// against the 0.16.0 tokenizer (test/helpers/scanners-0.16.0.ts) on every
// fixture line, on generated lines, on every UTF-16 code unit and on every
// surrogate pair split by a quote. One rule differs from 0.16.0: a quote right
// after a letter, digit, backslash or another such quote is a character of its
// word; the 0.16.0 tokenizer is read with those quotes hidden
// (test/helpers/quote-in-word.ts). Masking is security behaviour: these tests
// only add cases, and a word that compares differently can change what is
// masked, as the last cases show.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { tokenize } from '../src/engine/secrets/tokens';
import { secretSpans } from '../src/engine/secrets/spans';
import { maskSecretText, secretValueOffset } from '../src/engine/secrets/project';
import { RuleEngine, SchemaAwareParser, getVendor, sanitizeConfig, type IRule } from '../src/index';
import * as old from './helpers/scanners-0.16.0';
import * as oracle from './helpers/quote-in-word';

const FIXTURES = join(import.meta.dir, 'fixtures');
const SECRET_MASK_SOURCE = join(import.meta.dir, '..', 'src', 'engine', 'secrets', 'tokens.ts');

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
  '\u03A3', '\u03A3', '\u03C3', '\u0391', '\u0301', '.', ':', '\uD801', '\uDC00', '\uDC28',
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

const differences = (lines: readonly string[], expected: (line: string) => old.Token[] = oracle.tokenize): string[] => {
  const out: string[] = [];
  for (const line of lines) {
    if (JSON.stringify(tokenize(line)) !== JSON.stringify(expected(line))) out.push(JSON.stringify(line));
  }
  return out;
};

/** The source of `tokenize` and of `tokenWord`, the function it calls in the module. */
const tokenizeSource = (): { module: string; body: string } => {
  const module = readFileSync(SECRET_MASK_SOURCE, 'utf8');
  const from = module.indexOf('const tokenWord = ');
  const to = module.indexOf('\n// ----', from);
  return { module, body: from < 0 ? '' : module.slice(from, to < 0 ? module.length : to) };
};

describe('tokenize is the lexer\'s scan', () => {
  test('tokens.ts calls scanWords and holds no scanning loop of its own in tokenize or tokenWord', () => {
    const { module, body } = tokenizeSource();
    expect(/import \{[^}]*\bscanWords\b[^}]*\} from '\.\.\/\.\.\/parser\/lexLine'/.test(module)).toBe(true);
    expect(body).not.toBe('');
    expect(body).toContain('export const tokenize = ');
    expect(body).toContain('scanWords(line)');
    // the words are found by the lexer: no loop over the line's characters, no separator test, no quote state
    expect(body).not.toMatch(/for \(let i\b/);
    expect(body).not.toMatch(/line\.charCodeAt/);
    expect(body).not.toMatch(/\bquote = /);
    expect(body).not.toMatch(/=== 32\b|>= 9\b|<= 13\b|=== 34\b|=== 39\b/);
  });
});

describe('tokenize equals the 0.16.0 tokenizer, a quote inside a word read as a character', () => {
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
    for (const line of cases) expect(tokenize(line)).toEqual(oracle.tokenize(line));
    expect(tokenize('\u0391\u03A3"\u0392"')[0]?.word).toBe('\u03B1\u03C2\u03B2');
    // `"` after a letter is a character of the word: the second quoted part no longer joins the first
    expect(tokenize('key \u0391\u03A3"\u0392 \u0393"').map((t) => t.word)).toEqual(['key', '\u03B1\u03C2\u03B2', '\u03B3']);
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

describe('a surrogate pair split by a quote stays apart, as in 0.16.0', () => {
  test('the smallest case', () => {
    const line = '\uD801"\uDC00"';
    expect(tokenize(line)).toEqual(old.tokenize(line));
    // U+10400 as written: two lone surrogates in the line, which have no lower case
    expect(tokenize(line)[0]?.word).toBe('\uD801\uDC00');
  });

  test('every high surrogate before every low surrogate, a quote between them', () => {
    const lines: string[] = [];
    for (let h = 0xd800; h <= 0xdbff; h++) {
      const high = String.fromCharCode(h);
      for (let l = 0xdc00; l <= 0xdfff; l++) {
        const low = String.fromCharCode(l);
        lines.push(`${high}"${low}"`);
        // the astral letters with a lower case are in plane 1 (high surrogates U+D800 to U+D83F)
        if (h <= 0xd83f) lines.push(`"${high}"${low}`, `${high}''${low}`, `${high}'${low}'`);
      }
    }
    // a lone surrogate is no letter: a quote after it opens a string under both rules, so 0.16.0 is the oracle as it is
    expect(differences(lines, old.tokenize).slice(0, 10)).toEqual([]);
  }, 30_000);
});

describe('a word whose surrogates a quote splits masks as in 0.16.0', () => {
  // the nested line password compares its words with each other: the two first words read equal here
  const line = 'password user-name \uD801"\uDC00"\u03A3 Hunter2x \uD801"\uDC00"\u03C3';
  const context = { nested: true };
  const MASKED = 'password user-name ****';

  test('maskSecretText, secretSpans and secretValueOffset', () => {
    expect(maskSecretText(line, context)).toBe(MASKED);
    expect(secretSpans(line, context).map((s) => [s.start, s.end])).toEqual([
      [19, 24],
      [25, 33],
      [34, 39],
    ]);
    expect(secretValueOffset(line, context)).toBe(19);
  });

  test('a lower-case astral letter is not the same word as a split capital', () => {
    const shown = 'password user-name \uD801\uDC28 Hunter2x \uD801"\uDC00"';
    expect(maskSecretText(shown, context)).toBe('password user-name \uD801\uDC28 ****');
    expect(secretValueOffset(shown, context)).toBe(22);
  });

  test('a result node id and the sanitiser, keepText false and true', () => {
    const text = `line vty 0 4\n ${line}\n`;
    const nodes = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse(text);
    const echo: IRule = {
      id: 'T-ECHO-001',
      selector: 'password',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => ({ passed: false, message: node.id, ruleId: 'T-ECHO-001', nodeId: node.id, level: 'warning', loc: node.loc }),
    };
    const results = new RuleEngine().run(nodes, [echo]);
    expect(results.map((r) => r.nodeId)).toEqual([MASKED]);
    // the message masks the line's secret pieces wherever they stand
    expect(results.map((r) => r.message)).toEqual(['password user-name ****"****"**** **** ****"****"****']);
    for (const keepText of [false, true]) {
      expect(sanitizeConfig(text, { vendorId: 'cisco-ios', keepText }).text).toBe(
        'line vty 0 4\n password user-name sfsecret-1 sfsecret-2 sfsecret-3\n'
      );
    }
  });
});
