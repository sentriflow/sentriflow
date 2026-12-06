#!/usr/bin/env bun
/**
 * Structural invariants of the parser and the secret masker, over the repository's fixtures and the corpus.
 *
 *   bun scripts/corpus/invariants.ts [--cache .corpus-cache] [--root <engine checkout>]
 *                                    [--only size,coverage,masking,respace]
 *
 * - size: the text a file's nodes hold (`rawText`, a statement cut from its parent's line counted once) is
 *   at most three times the file's length (`rawTextRatio`).
 * - coverage: every statement line (not blank, not a comment, not a block ender) lies inside some node's
 *   lines, in the layouts read line by line where they stand (`indent`, `brace`); a line the parser
 *   shortened (`LINE_TOO_LONG`) is left out (`lineCoverage`).
 * - masking: on every line a node starts on, with that line's context from the tree, the three masking
 *   outputs agree: `maskSecretWords` is the line with each span of `secretSpans` masked, and
 *   `maskSecretText` differs from the line exactly when there is a span, from the first span's start; the
 *   differences the outputs have by design are listed at `maskingDisagreements`.
 * - respace: the results on the text respaced in each mode (respace.ts) equal the results as written
 *   (location, rule id, passed, level).
 *
 * A difference is accepted only when it is listed: scripts/corpus/invariant-exceptions.json for coverage and
 * masking (by vendor and shape), scripts/corpus/respace-exceptions.json for respacing (by rule and vendor).
 * When every check runs, an exception that no fixture and no corpus file needs is stale and fails the run.
 * Prints keys, line numbers, rule ids and shapes; never configuration text. Exits 1 on any failure.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { sanitizeText, type ConfigNode, type VendorSchema } from '@sentriflow/core';
import * as secretMask from '../../packages/core/src/engine/secretMask';
import { diffEntries, type DiffEntry } from './diff-results';
import {
  REPO_ROOT,
  corpusFiles,
  fileResults,
  fixtureFiles,
  loadEngine,
  parseFile,
  type CorpusFile,
  type Engine,
  type FileResults,
  type SecretMaskModule,
} from './full-results';
import { RESPACE_MODES, type RespaceMode } from './respace';

export const RAW_TEXT_LIMIT = 3;

export class InvariantsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvariantsError';
  }
}

// ---------------------------------------------------------------------------
// Exceptions

export type InvariantName = 'coverage' | 'masking';

export interface InvariantException {
  invariant: InvariantName;
  vendor: string;
  shape: string;
  reason: string;
}

export interface RespaceException {
  ruleId: string;
  vendor: string;
  reason: string;
}

export const INVARIANT_EXCEPTIONS_FILE = join(import.meta.dir, 'invariant-exceptions.json');
export const RESPACE_EXCEPTIONS_FILE = join(import.meta.dir, 'respace-exceptions.json');

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

const text = (o: Record<string, unknown>, key: string, where: string): string => {
  const v = o[key];
  if (typeof v !== 'string' || v.trim() === '') throw new InvariantsError(`${where}: "${key}" must be a non-empty string`);
  return v;
};

/** Validates invariant-exceptions.json: every entry names an invariant, a vendor, a shape and a reason. */
export function parseInvariantExceptions(raw: unknown): InvariantException[] {
  if (!Array.isArray(raw)) throw new InvariantsError('invariant exceptions must be a list');
  return raw.map((e: unknown, i) => {
    const where = `invariant exceptions [${i}]`;
    if (!isRecord(e)) throw new InvariantsError(`${where} must be an object`);
    const invariant = text(e, 'invariant', where);
    if (invariant !== 'coverage' && invariant !== 'masking') throw new InvariantsError(`${where}: "invariant" must be "coverage" or "masking"`);
    return { invariant, vendor: text(e, 'vendor', where), shape: text(e, 'shape', where), reason: text(e, 'reason', where) };
  });
}

/** Validates respace-exceptions.json: every entry names a rule, a vendor and a reason. */
export function parseRespaceExceptions(raw: unknown): RespaceException[] {
  if (!Array.isArray(raw)) throw new InvariantsError('respace exceptions must be a list');
  return raw.map((e: unknown, i) => {
    const where = `respace exceptions [${i}]`;
    if (!isRecord(e)) throw new InvariantsError(`${where} must be an object`);
    return { ruleId: text(e, 'ruleId', where), vendor: text(e, 'vendor', where), reason: text(e, 'reason', where) };
  });
}

export const loadInvariantExceptions = (): InvariantException[] =>
  parseInvariantExceptions(JSON.parse(readFileSync(INVARIANT_EXCEPTIONS_FILE, 'utf8')));

export const loadRespaceExceptions = (): RespaceException[] =>
  parseRespaceExceptions(JSON.parse(readFileSync(RESPACE_EXCEPTIONS_FILE, 'utf8')));

// ---------------------------------------------------------------------------
// Lines

/** The lines of a text, without the `\r` of a CRLF line end; numbered from 0 like `ConfigNode.loc`. */
export const textLines = (text: string): string[] => text.split('\n').map((line) => line.replace(/\r$/, ''));

/** A line that is only block structure in the brace layout (`}`, `};`, a lone `{`). */
const BRACE_STRUCTURE = /^[{};\s]*$/;

/** Visits every node below `nodes`, depth first. */
const eachNode = (nodes: readonly ConfigNode[], visit: (node: ConfigNode) => void): void => {
  const stack = [...nodes].reverse();
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node) break;
    visit(node);
    for (let i = node.children.length - 1; i >= 0; i--) {
      const child = node.children[i];
      if (child) stack.push(child);
    }
  }
};

/** Layouts read line by line, each line where it stands: every statement line must lie inside a node. */
export const LINE_FORMATS: ReadonlySet<string> = new Set(['indent', 'brace']);

/** Opened minus closed braces of a line, outside double-quoted strings. */
const braceBalance = (line: string): number => {
  let depth = 0;
  let quoted = false;
  for (const char of line) {
    if (char === '"') quoted = !quoted;
    else if (!quoted && char === '{') depth++;
    else if (!quoted && char === '}') depth--;
  }
  return depth;
};

/**
 * Which lines of a brace-layout text are comments beyond the vendor's one-line patterns: the lines of a
 * `/* ... *\/` comment that spans lines, and the body of a block opened on a comment line (Junos
 * `inactive: name {`, whose whole block is deactivated). `line` is the sanitised line; returns what is left
 * of it once comments are removed (empty for a comment line).
 */
const braceComments = (vendor: Pick<VendorSchema, 'commentPatterns'>): ((line: string) => string) => {
  let inComment = false;
  let commentDepth = 0;
  return (line: string): string => {
    let rest = line;
    if (inComment) {
      const close = rest.indexOf('*/');
      if (close < 0) return '';
      inComment = false;
      rest = rest.slice(close + 2);
    }
    rest = rest.replace(/\/\*.*?\*\//g, ' ');
    const open = rest.indexOf('/*');
    if (open >= 0) {
      inComment = true;
      rest = rest.slice(0, open);
    }
    rest = rest.trim();
    if (commentDepth > 0) {
      commentDepth = Math.max(0, commentDepth + braceBalance(rest));
      return '';
    }
    if (rest !== '' && vendor.commentPatterns.some((re) => re.test(rest))) {
      commentDepth = Math.max(0, braceBalance(rest));
      return '';
    }
    return rest;
  };
};

/**
 * The statement lines of `text` (0-based) that lie inside no node's lines (`loc.startLine` to
 * `loc.endLine`; the virtual root is not a node of the text). A statement line is one that, as the parser
 * reads it (`sanitizeText`), is not blank and matches none of the vendor's comment patterns or block
 * enders; in the brace layout a line that is only braces and semicolons, a `/* *\/` comment over several
 * lines and the body of a block opened on a comment line (`inactive: name {`) are not statements either.
 * Lines in `skip` are left out. Only the `indent` and `brace` layouts are checked: a `set` text applies
 * `delete` and `deactivate` lines and merges repeated statements, an `xml` or `flat` text is rebuilt, so
 * there a line need not have a node of its own.
 */
export function lineCoverage(
  text: string,
  ast: readonly ConfigNode[],
  vendor: Pick<VendorSchema, 'commentPatterns' | 'blockEnders'>,
  inputFormat: string,
  skip: ReadonlySet<number> = new Set()
): number[] {
  if (!LINE_FORMATS.has(inputFormat)) return [];
  const brace = inputFormat === 'brace';
  const covered = new Set<number>();
  eachNode(ast, (node) => {
    if (node.type === 'virtual_root' || !node.loc) return;
    for (let line = node.loc.startLine; line <= node.loc.endLine; line++) covered.add(line);
  });
  const uncommented = braceComments(vendor);
  const out: number[] = [];
  textLines(text).forEach((raw, i) => {
    let line = sanitizeText(raw);
    // comment state runs over every line, covered or not
    if (brace) line = uncommented(line);
    if (covered.has(i) || skip.has(i) || line === '') return;
    if (vendor.commentPatterns.some((re) => re.test(line))) return;
    if (vendor.blockEnders.some((re) => re.test(line))) return;
    if (brace && BRACE_STRUCTURE.test(line)) return;
    out.push(i);
  });
  return out;
}

/** The lines a `LINE_TOO_LONG` warning names. */
export const longLines = (warnings: ReadonlyArray<{ code: string; lines: readonly number[] }>): Set<number> =>
  new Set(warnings.filter((w) => w.code === 'LINE_TOO_LONG').flatMap((w) => w.lines));

/**
 * The text the nodes hold (`rawText`), over the text's length. A node whose `rawText` is its parent's (a
 * statement cut from its parent's line: a `set` path, a one-line brace block, a one-line XML document) adds
 * nothing, since it holds the same line, not a copy of more text; the virtual root's placeholder text is not
 * counted. A node holding text of lines that are not its own (a sibling's, the rest of a block) adds it.
 */
export function rawTextRatio(text: string, ast: readonly ConfigNode[]): number {
  let total = 0;
  const walk = (nodes: readonly ConfigNode[], parent: string | undefined): void => {
    for (const node of nodes) {
      const own = node.type === 'virtual_root' ? undefined : node.rawText;
      if (own !== undefined && own !== parent) total += own.length;
      walk(node.children, own);
    }
  };
  walk(ast, undefined);
  return text.length === 0 ? total : total / text.length;
}

// ---------------------------------------------------------------------------
// Masking agreement

/**
 * What disagrees on a line, as `maskingAgreement` reports it. The outputs differ by design in ways that
 * are not reported (see `maskingDisagreements`); these are the rest.
 */
export type MaskingShape =
  /** `maskSecretWords` shows a piece of a span that it masks as the value of a secret keyword. */
  | 'words-show-span'
  /** `maskSecretWords` masks a piece that is no piece of any span on the line. */
  | 'words-hide-outside-spans'
  /** As `words-hide-outside-spans`, the pieces being the Junos `## SECRET-DATA` marker after a value. */
  | 'words-hide-secret-data-marker'
  /** As `words-hide-outside-spans`, the pieces being the closing tag of an XML element (`</name>`). */
  | 'words-hide-closing-tag'
  /** `maskSecretText` left the line unchanged although it has a span. */
  | 'span-without-text'
  /** `maskSecretText` changed the line before its first span. */
  | 'text-before-span'
  /** `maskSecretText` does not mask from the first span's start. */
  | 'text-after-span'
  /** `maskSecretText` changed a line that has no span, other than by masking it from some point to its end. */
  | 'text-without-span';

export interface MaskingDisagreement {
  /** 0-based. */
  line: number;
  shape: MaskingShape;
}

/**
 * The separators between the pieces `maskSecretWords` masks one by one (whitespace, quotes, `;`, `,`,
 * brackets, `<`, `>`, `=`): a value's piece is masked, the separators around it are kept.
 */
const PIECE_SEPARATORS = /[\s"'`\\;,{}[\]()<>=]+/;

const piecesOf = (text: string): string[] => text.split(PIECE_SEPARATORS).filter((p) => p !== '');

/** How often each piece occurs, counting pieces that are a mask (`****`) apart. */
const pieceCounts = (text: string, mask: string): Map<string, number> => {
  const counts = new Map<string, number>();
  for (const piece of piecesOf(text)) {
    if (piece.includes(mask)) continue;
    counts.set(piece, (counts.get(piece) ?? 0) + 1);
  }
  return counts;
};

type Context = { snmp: boolean; nested: boolean };

/** A plain secret: every word masker masks it as the value of `key-string`. */
const CANARY = 'Example-Key-1';

/** The shape of pieces `maskSecretWords` hides outside every span (lower case). */
const hiddenShape = (pieces: readonly string[]): MaskingShape => {
  if (pieces.every((p) => p === 'secret-data' || p === '##')) return 'words-hide-secret-data-marker';
  if (pieces.every((p) => /^\/[a-z][\w.:-]*$/.test(p))) return 'words-hide-closing-tag';
  return 'words-hide-outside-spans';
};

/**
 * The line as `maskSecretWords` would print it if it masked exactly the spans: each piece of each span
 * masked, except a piece the word masker shows as the value of a secret keyword (`key-string <piece>`: a
 * placeholder such as `xxxx` or `<removed>`, a keyword such as `password`, a piece shorter than three
 * characters, a number shorter than four digits). That judgement is the word masker's own; nothing here
 * decides what a secret looks like, except that a masker which shows a plain secret (`Example-Key-1`)
 * there is not asked.
 */
const expectedWords = (line: string, spans: ReadonlyArray<{ start: number; end: number }>, masker: SecretMaskModule): string => {
  // a word masker that shows even a plain secret is asked nothing: every piece of a span is then expected masked
  const judges = masker.maskSecretWords(`key-string ${CANARY}`, { nested: true }) !== `key-string ${CANARY}`;
  const shown = (piece: string): boolean => judges && masker.maskSecretWords(`key-string ${piece}`, { nested: true }) === `key-string ${piece}`;
  let out = '';
  let at = 0;
  for (const span of spans) {
    out += line.slice(at, span.start);
    const text = line.slice(span.start, span.end);
    out += text.replace(/[^\s"'`\\;,{}[\]()<>=]+/g, (piece) => (shown(piece) ? piece : masker.SECRET_MASK));
    at = span.end;
  }
  return out + line.slice(at);
};

/**
 * The disagreements of the three masking outputs on every line a node starts on, each line with the
 * context the engine's own walk gives it (`lineSecretContexts`, and the nested flag of `nestedSecretLines`).
 * `lines` are the source lines (`textLines`); `masker` is the secret masker checked, by default this
 * repository's.
 *
 * `maskSecretWords` (W) must show no piece that the spans of `secretSpans` (S) hide, and hide no piece
 * that is not a piece of some span. `maskSecretText` (T) must keep the line before the first span and
 * mask from there; with no span it must leave the line unchanged. Allowed by design, and not reported:
 * - W works piece by piece: it keeps the separators inside a value (`****=`, `"****{x}"`), shows a piece
 *   it never takes for a secret (see `expectedWords`), and masks a secret piece wherever it occurs on the
 *   line, also outside the span it was found in.
 * - T masks a quoted value whole, from its opening quote; S leaves the quotes outside the span.
 * - T fails closed: with no span it may still mask the line from some point to its end (an empty quoted
 *   value, a block opened after a bare secret keyword, armored key text, the options after a default
 *   SNMP community name, which T masks and S leaves out).
 */
export function maskingDisagreements(
  ast: readonly ConfigNode[],
  lines: readonly string[],
  masker: SecretMaskModule = secretMask
): MaskingDisagreement[] {
  const contexts = masker.lineSecretContexts(ast);
  const nested = masker.nestedSecretLines(ast);
  const mask = masker.SECRET_MASK;
  const out: MaskingDisagreement[] = [];
  for (const index of [...contexts.keys()].sort((a, b) => a - b)) {
    const line = lines[index];
    const scope = contexts.get(index);
    if (line === undefined || !scope) continue;
    const context: Context = { snmp: scope.snmp, nested: nested.has(index) };
    const spans = masker.secretSpans(line, context);
    const report = (shape: MaskingShape): void => {
      out.push({ line: index, shape });
    };

    // W against S, piece by piece
    const words = pieceCounts(masker.maskSecretWords(line, context), mask);
    const expected = pieceCounts(expectedWords(line, spans, masker), mask);
    const secret = new Set(spans.flatMap((s) => piecesOf(line.slice(s.start, s.end)).map((p) => p.toLowerCase())));
    let shows = false;
    const hidden: string[] = [];
    for (const [piece, n] of words) if (n > (expected.get(piece) ?? 0)) shows = true;
    for (const [piece, n] of expected) {
      if (n > (words.get(piece) ?? 0) && !secret.has(piece.toLowerCase())) hidden.push(piece.toLowerCase());
    }
    if (shows) report('words-show-span');
    if (hidden.length > 0) report(hiddenShape(hidden));

    // T against S
    const masked = masker.maskSecretText(line, context);
    const first = spans[0];
    if (!first) {
      const at = masked.endsWith(mask) ? masked.length - mask.length : -1;
      if (masked !== line && (at < 0 || !line.startsWith(masked.slice(0, at)))) report('text-without-span');
      continue;
    }
    if (masked === line) {
      report('span-without-text');
      continue;
    }
    // a quoted value is masked from its opening quote
    const quote = line[first.start - 1];
    const from = (quote === '"' || quote === "'") && !masked.startsWith(line.slice(0, first.start)) ? first.start - 1 : first.start;
    if (!masked.startsWith(line.slice(0, from))) report('text-before-span');
    else if (!masked.slice(from).startsWith(mask)) report('text-after-span');
  }
  return out;
}

/**
 * `maskingDisagreements` as lines, `<1-based line> <shape>`: empty when the three outputs agree.
 * `masker` defaults to this repository's secret masker.
 */
export function maskingAgreement(ast: readonly ConfigNode[], lines: readonly string[], masker: SecretMaskModule = secretMask): string[] {
  return maskingDisagreements(ast, lines, masker).map((d) => `${d.line + 1} ${d.shape}`);
}

// ---------------------------------------------------------------------------
// The checks over fixtures and corpus

export type CheckName = 'size' | 'coverage' | 'masking' | 'respace';
export const CHECKS: readonly CheckName[] = ['size', 'coverage', 'masking', 'respace'];

/** A difference no exception covers: where, which check, and what (a shape, a ratio, or a rule id and kind). */
export interface Finding {
  key: string;
  vendor: string;
  check: CheckName;
  /** 1-based; 0 for the whole file. */
  line: number;
  detail: string;
}

/** Counts per vendor: the baseline later runs compare with. */
export interface VendorCounts {
  files: number;
  maxRatio: number;
  coverageLines: number;
  uncovered: number;
  uncoveredExcepted: number;
  maskingLines: number;
  disagreements: number;
  disagreementsExcepted: number;
  /** Mode -> result differences from the text as written, and how many of them an exception covers. */
  respace: Record<RespaceMode, { diffs: number; excepted: number }>;
}

export interface InvariantRun {
  findings: Finding[];
  counts: Map<string, VendorCounts>;
  /** Exception keys (`exceptionKey`, `respaceKey`) that covered a difference, with how many. */
  used: Map<string, number>;
}

export const emptyInvariantRun = (): InvariantRun => ({ findings: [], counts: new Map(), used: new Map() });

export const exceptionKey = (invariant: InvariantName, vendor: string, shape: string): string => `${invariant}\u0000${vendor}\u0000${shape}`;
export const respaceKey = (ruleId: string, vendor: string): string => `respace\u0000${ruleId}\u0000${vendor}`;

export interface ExceptionLists {
  invariants: readonly InvariantException[];
  respace: readonly RespaceException[];
}

const countsOf = (run: InvariantRun, vendor: string): VendorCounts => {
  let counts = run.counts.get(vendor);
  if (!counts) {
    counts = {
      files: 0,
      maxRatio: 0,
      coverageLines: 0,
      uncovered: 0,
      uncoveredExcepted: 0,
      maskingLines: 0,
      disagreements: 0,
      disagreementsExcepted: 0,
      respace: { double: { diffs: 0, excepted: 0 }, tab: { diffs: 0, excepted: 0 }, mixed: { diffs: 0, excepted: 0 } },
    };
    run.counts.set(vendor, counts);
  }
  return counts;
};

/** The shape of an uncovered line, for invariant-exceptions.json: the layout it was read in. */
export const coverageShape = (inputFormat: string): string => `${inputFormat}-statement`;

/** The result differences between a text as written and respaced in `mode`, as diff entries. */
export function respaceDifferences(engine: Engine, file: CorpusFile, mode: RespaceMode, asWritten: FileResults = fileResults(engine, file.key, file.vendor, file.text)): DiffEntry[] {
  const respaced = fileResults(engine, file.key, file.vendor, file.text, mode);
  return diffEntries([asWritten], [respaced], 'results', true);
}

/** Runs `checks` on one file and adds what it finds to `run`. */
export function checkFile(engine: Engine, file: CorpusFile, checks: ReadonlySet<CheckName>, exceptions: ExceptionLists, run: InvariantRun): void {
  const counts = countsOf(run, file.vendor);
  counts.files++;
  const use = (key: string): void => {
    run.used.set(key, (run.used.get(key) ?? 0) + 1);
  };
  const excepted = (invariant: InvariantName, shape: string): boolean => {
    const hit = exceptions.invariants.some((e) => e.invariant === invariant && e.vendor === file.vendor && e.shape === shape);
    if (hit) use(exceptionKey(invariant, file.vendor, shape));
    return hit;
  };
  const find = (check: CheckName, line: number, detail: string): void => {
    run.findings.push({ key: file.key, vendor: file.vendor, check, line, detail });
  };

  const parsed = parseFile(engine, file.vendor, file.text);
  if (parsed.crashed) {
    find('size', 0, `parse threw ${parsed.crashed}`);
    return;
  }
  if (checks.has('size')) {
    const ratio = rawTextRatio(file.text, parsed.ast);
    counts.maxRatio = Math.max(counts.maxRatio, ratio);
    if (ratio > RAW_TEXT_LIMIT) find('size', 0, `rawText ${ratio.toFixed(2)} times the input`);
  }
  if (checks.has('coverage') && LINE_FORMATS.has(parsed.inputFormat)) {
    counts.coverageLines += textLines(file.text).length;
    const vendor = engine.core.getVendor(file.vendor);
    const shape = coverageShape(parsed.inputFormat);
    for (const line of lineCoverage(file.text, parsed.ast, vendor, parsed.inputFormat, longLines(parsed.warnings))) {
      if (excepted('coverage', shape)) counts.uncoveredExcepted++;
      else {
        counts.uncovered++;
        find('coverage', line + 1, shape);
      }
    }
  }
  if (checks.has('masking')) {
    counts.maskingLines += engine.secretMask.lineSecretContexts(parsed.ast).size;
    for (const d of maskingDisagreements(parsed.ast, textLines(file.text), engine.secretMask)) {
      if (excepted('masking', d.shape)) counts.disagreementsExcepted++;
      else {
        counts.disagreements++;
        find('masking', d.line + 1, d.shape);
      }
    }
  }
  if (checks.has('respace')) {
    const asWritten = fileResults(engine, file.key, file.vendor, file.text);
    for (const mode of RESPACE_MODES) {
      for (const e of respaceDifferences(engine, file, mode, asWritten)) {
        const hit = e.ruleId !== '' && exceptions.respace.some((x) => x.ruleId === e.ruleId && x.vendor === file.vendor);
        if (hit) {
          use(respaceKey(e.ruleId, file.vendor));
          counts.respace[mode].excepted++;
        } else {
          counts.respace[mode].diffs++;
          find('respace', e.line, `${e.ruleId || '-'} ${e.kind} ${mode}`);
        }
      }
    }
  }
}

/** Exceptions that covered nothing in a run of `checks`: stale, to be removed. */
export function staleExceptions(exceptions: ExceptionLists, run: InvariantRun, checks: ReadonlySet<CheckName>): string[] {
  const out: string[] = [];
  for (const e of exceptions.invariants) {
    if (checks.has(e.invariant) && !run.used.has(exceptionKey(e.invariant, e.vendor, e.shape))) out.push(`${e.invariant} ${e.vendor} ${e.shape}`);
  }
  if (checks.has('respace')) {
    for (const e of exceptions.respace) if (!run.used.has(respaceKey(e.ruleId, e.vendor))) out.push(`respace ${e.ruleId} ${e.vendor}`);
  }
  return out;
}

export const formatFinding = (f: Finding): string => `${f.key} ${f.check} ${f.line} ${f.detail}`;

// ---------------------------------------------------------------------------
// Command line

export interface InvariantArgs {
  cache: string;
  root: string;
  checks: Set<CheckName>;
}

export function parseInvariantArgs(argv: string[], env: Record<string, string | undefined> = process.env): InvariantArgs {
  const args: InvariantArgs = { cache: env['SENTRIFLOW_CORPUS_CACHE'] ?? '.corpus-cache', root: REPO_ROOT, checks: new Set(CHECKS) };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag !== '--cache' && flag !== '--root' && flag !== '--only') throw new InvariantsError(`unknown option: ${flag ?? ''}`);
    if (value === undefined) throw new InvariantsError(`${flag} needs a value`);
    i++;
    if (flag === '--cache') args.cache = value;
    else if (flag === '--root') args.root = value;
    else {
      const names = value.split(',').filter(Boolean);
      const unknown = names.filter((n) => !(CHECKS as readonly string[]).includes(n));
      if (names.length === 0 || unknown.length > 0) throw new InvariantsError(`--only takes ${CHECKS.join(',')}`);
      args.checks = new Set(names as CheckName[]);
    }
  }
  return args;
}

const vendorLine = (vendor: string, c: VendorCounts, checks: ReadonlySet<CheckName>): string => {
  const parts = [`${vendor}: ${c.files} files`];
  if (checks.has('size')) parts.push(`size max ${c.maxRatio.toFixed(2)}`);
  if (checks.has('coverage')) parts.push(`coverage ${c.uncovered} uncovered (${c.uncoveredExcepted} excepted) of ${c.coverageLines} lines`);
  if (checks.has('masking')) parts.push(`masking ${c.disagreements} disagreements (${c.disagreementsExcepted} excepted) on ${c.maskingLines} lines`);
  if (checks.has('respace')) {
    parts.push(`respace ${RESPACE_MODES.map((m) => `${m} ${c.respace[m].diffs} (${c.respace[m].excepted} excepted)`).join(', ')}`);
  }
  return parts.join('; ');
};

async function main(): Promise<void> {
  const args = parseInvariantArgs(process.argv.slice(2));
  const engine = await loadEngine(args.root);
  const exceptions: ExceptionLists = { invariants: loadInvariantExceptions(), respace: loadRespaceExceptions() };
  const fixtures = fixtureFiles((id) => engine.core.isValidVendor(id));
  const corpus = corpusFiles(args.cache);
  const run = emptyInvariantRun();
  for (const file of [...fixtures, ...corpus]) checkFile(engine, file, args.checks, exceptions, run);

  for (const finding of run.findings) console.log(formatFinding(finding));
  for (const [key, n] of [...run.used].sort()) console.log(`excepted ${n}: ${key.split('\u0000').join(' ')}`);
  const stale = corpus.length > 0 ? staleExceptions(exceptions, run, args.checks) : [];
  for (const line of stale) console.log(`stale exception: ${line}`);
  console.log('');
  for (const [vendor, counts] of [...run.counts].sort(([a], [b]) => a.localeCompare(b))) console.log(vendorLine(vendor, counts, args.checks));
  console.log(
    `\n${corpus.length} corpus files and ${fixtures.length} fixtures, checks ${[...args.checks].join(',')}: ` +
      `${run.findings.length} failures, ${[...run.used.values()].reduce((n, v) => n + v, 0)} excepted, ${stale.length} stale exceptions`
  );
  if (corpus.length === 0) console.error('no corpus files were read: run scripts/corpus/fetch.ts first');
  if (corpus.length === 0 || run.findings.length > 0 || stale.length > 0) process.exitCode = 1;
}

if (import.meta.main) await main();
