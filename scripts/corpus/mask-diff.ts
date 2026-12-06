#!/usr/bin/env bun
/**
 * Masking differential between two engines.
 *
 *   bun scripts/corpus/mask-diff.ts --base <engine checkout> [--head <engine checkout>] [--cache .corpus-cache]
 *
 * For every line a node starts on, in every fixture of this repository (packages/core/test/fixtures/<vendor>/)
 * and every corpus file, each engine parses the file and gives the line its context from its own tree
 * (`lineSecretContexts` and `nestedSecretLines`); then `maskSecretText` (T), `maskSecretWords` (W) and the
 * line with the spans of `secretSpans` masked (S) are compared between the two. A difference is
 * `MASKS-LESS` when the head shows some piece of the line more often than the base does, `masks-more`
 * when the base shows a piece the head masks and nothing the other way, and `equal` when both show the
 * same pieces in a different text. Prints key, 1-based line, output and class for each difference, then the
 * counts; exits 1 on any `MASKS-LESS`. Never prints configuration text.
 */

import { resolve } from 'path';
import type { ConfigNode } from '@sentriflow/core';
import { REPO_ROOT, corpusFiles, fixtureFiles, loadEngine, parseFile, type CorpusFile, type Engine, type SecretMaskModule } from './full-results';
import { textLines } from './invariants';

export type MaskClass = 'equal' | 'masks-more' | 'MASKS-LESS';
export type MaskOutput = 'T' | 'W' | 'S';

export interface MaskDifference {
  key: string;
  /** 1-based. */
  line: number;
  output: MaskOutput;
  kind: MaskClass;
}

export class MaskDiffError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MaskDiffError';
  }
}

/** The separators between the pieces of a line (as maskSecretWords splits a value). */
const PIECE_SEPARATORS = /[\s"'`\\;,{}[\]()<>=]+/;

/** How often each piece of `text` is shown, pieces holding the mask left out. */
export const shownPieces = (text: string, mask: string): Map<string, number> => {
  const counts = new Map<string, number>();
  for (const piece of text.split(PIECE_SEPARATORS)) {
    if (piece === '' || piece.includes(mask)) continue;
    counts.set(piece, (counts.get(piece) ?? 0) + 1);
  }
  return counts;
};

/** How `head` masks compared with `base`, two masked forms of the same line. */
export function classify(base: string, head: string, mask: string): MaskClass {
  const b = shownPieces(base, mask);
  const h = shownPieces(head, mask);
  for (const [piece, n] of h) if (n > (b.get(piece) ?? 0)) return 'MASKS-LESS';
  for (const [piece, n] of b) if (n > (h.get(piece) ?? 0)) return 'masks-more';
  return 'equal';
}

/** The line with each span replaced by the mask. */
const spansMasked = (line: string, spans: ReadonlyArray<{ start: number; end: number }>, mask: string): string => {
  let out = '';
  let at = 0;
  for (const span of spans) {
    out += line.slice(at, span.start) + mask;
    at = span.end;
  }
  return out + line.slice(at);
};

type LineContext = { snmp: boolean; nested: boolean };

/** Each line a node starts on, with its context, as one engine reads the file. */
const lineContexts = (engine: Engine, file: CorpusFile): Map<number, LineContext> => {
  const parsed = parseFile(engine, file.vendor, file.text);
  const ast: ConfigNode[] = parsed.ast;
  const contexts = engine.secretMask.lineSecretContexts(ast);
  const nested = engine.secretMask.nestedSecretLines(ast);
  const out = new Map<number, LineContext>();
  for (const [line, scope] of contexts) out.set(line, { snmp: scope.snmp, nested: nested.has(line) });
  return out;
};

const outputs = (masker: SecretMaskModule, line: string, context: LineContext | undefined): Record<MaskOutput, string> => {
  // a line one engine gives no context: unknown SNMP, nested by its indentation (the maskers' own default)
  const c = context ?? {};
  return {
    T: masker.maskSecretText(line, c),
    W: masker.maskSecretWords(line, c),
    S: spansMasked(line, masker.secretSpans(line, c), masker.SECRET_MASK),
  };
};

/** The masking differences of one file between two engines, and how many lines were compared. */
export function fileMaskDiff(base: Engine, head: Engine, file: CorpusFile): { lines: number; differences: MaskDifference[] } {
  const lines = textLines(file.text);
  const baseContexts = lineContexts(base, file);
  const headContexts = lineContexts(head, file);
  const indices = [...new Set([...baseContexts.keys(), ...headContexts.keys()])].sort((a, b) => a - b);
  const differences: MaskDifference[] = [];
  for (const index of indices) {
    const line = lines[index];
    if (line === undefined) continue;
    const b = outputs(base.secretMask, line, baseContexts.get(index));
    const h = outputs(head.secretMask, line, headContexts.get(index));
    for (const output of ['T', 'W', 'S'] as const) {
      if (b[output] === h[output]) continue;
      differences.push({ key: file.key, line: index + 1, output, kind: classify(b[output], h[output], head.secretMask.SECRET_MASK) });
    }
  }
  return { lines: indices.length, differences };
}

export function parseMaskDiffArgs(argv: string[], env: Record<string, string | undefined> = process.env): { base: string; head: string; cache: string } {
  let base = '';
  let head = REPO_ROOT;
  let cache = env['SENTRIFLOW_CORPUS_CACHE'] ?? '.corpus-cache';
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag !== '--base' && flag !== '--head' && flag !== '--cache') throw new MaskDiffError(`unknown option: ${flag ?? ''}`);
    if (value === undefined) throw new MaskDiffError(`${flag} needs a value`);
    i++;
    if (flag === '--base') base = value;
    else if (flag === '--head') head = value;
    else cache = value;
  }
  if (base === '') throw new MaskDiffError('--base <engine checkout> is required');
  return { base: resolve(base), head: resolve(head), cache };
}

async function main(): Promise<void> {
  const args = parseMaskDiffArgs(process.argv.slice(2));
  const base = await loadEngine(args.base);
  const head = await loadEngine(args.head);
  const fixtures = fixtureFiles((id) => head.core.isValidVendor(id));
  const corpus = corpusFiles(args.cache);
  const totals: Record<MaskClass, number> = { equal: 0, 'masks-more': 0, 'MASKS-LESS': 0 };
  let lines = 0;
  for (const file of [...fixtures, ...corpus]) {
    const result = fileMaskDiff(base, head, file);
    lines += result.lines;
    for (const d of result.differences) {
      totals[d.kind]++;
      console.log(`${d.key} ${d.line} ${d.output} ${d.kind}`);
    }
  }
  const count = totals.equal + totals['masks-more'] + totals['MASKS-LESS'];
  console.log(
    `\n${corpus.length} corpus files and ${fixtures.length} fixtures, ${lines} lines: ${count} differences ` +
      `(${totals.equal} equal, ${totals['masks-more']} masks-more, ${totals['MASKS-LESS']} MASKS-LESS)`
  );
  if (corpus.length === 0) console.error('no corpus files were read: run scripts/corpus/fetch.ts first');
  if (corpus.length === 0 || totals['MASKS-LESS'] > 0) process.exitCode = 1;
}

if (import.meta.main) await main();
