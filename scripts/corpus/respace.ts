/**
 * Respacing: a configuration with the spacing between the words of its lines changed, and nothing else.
 * Results on respaced text must equal results as written (scripts/corpus/invariants.ts, `respace`),
 * except for the rules listed in scripts/corpus/respace-exceptions.json.
 *
 * Each single space between two words of a line, outside quoted strings and after the indentation,
 * becomes two spaces (`double`), a tab (`tab`), or one of the two chosen by a seeded generator
 * (`mixed`, the same text for the same seed). The words are the line lexer's (`scanWords`), so a quote
 * opens and closes as in the parser's statement spacing: a `"` or `'` at the start of a word or after
 * punctuation opens a quoted string, up to the same character; a quote right after a letter or digit
 * (`l'admin`) is a character of its word; an unclosed quote runs to the end of the line. Runs of
 * whitespace that are not a single space are kept as written, so the line count and the indentation
 * never change.
 */
import { scanWords } from '@sentriflow/core';

export type RespaceMode = 'double' | 'tab' | 'mixed';

export const RESPACE_MODES: readonly RespaceMode[] = ['double', 'tab', 'mixed'];

export const isRespaceMode = (value: string): value is RespaceMode => (RESPACE_MODES as readonly string[]).includes(value);

/** The seed `respace` uses when none is given. */
export const DEFAULT_SEED = 1;

/** A small seeded generator (mulberry32): the same seed gives the same sequence. */
const generator = (seed: number): (() => number) => {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

const isSpace = (char: string | undefined): boolean => char !== undefined && /\s/.test(char);

const respaceLine = (line: string, separator: () => string): string => {
  const words = scanWords(line);
  let out = '';
  let at = 0;
  for (let k = 1; k < words.length; k++) {
    const before = words[k - 1];
    const word = words[k];
    if (!before || !word) continue;
    // a single space between two words: something other than whitespace on both sides
    if (word.start - before.end === 1 && line[before.end] === ' ' && !isSpace(line[before.end - 1]) && !isSpace(line[word.start])) {
      out += line.slice(at, before.end) + separator();
      at = word.start;
    }
  }
  return out + line.slice(at);
};

/** `text` with each single space between the words of each line respaced as `mode` says. */
export function respace(text: string, mode: RespaceMode, seed: number = DEFAULT_SEED): string {
  const random = generator(seed);
  const separator =
    mode === 'double' ? () => '  ' : mode === 'tab' ? () => '\t' : () => (random() < 0.5 ? '  ' : '\t');
  return text
    .split('\n')
    .map((line) => respaceLine(line, separator))
    .join('\n');
}
