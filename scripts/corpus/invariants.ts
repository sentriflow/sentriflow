#!/usr/bin/env bun
/**
 * Structural invariants of the parser and the secret masker, over the repository's fixtures and the corpus.
 *
 *   bun scripts/corpus/invariants.ts [--cache .corpus-cache] [--root <engine checkout>]
 *                                    [--only size,coverage,masking,respace,lines]
 *
 * - size: the text a file's nodes hold (`rawText`; a node that holds its parent's text and starts on its
 *   parent's line counted once) is at most three times the file's length (`rawTextRatio`).
 * - coverage: every statement line (not blank, not a comment, not a block ender) has a node that starts on
 *   it or a childless node over several lines around it, in the layouts read line by line where they stand
 *   (`indent`, `brace`); a line the parser shortened (`LINE_TOO_LONG`) is left out (`lineCoverage`).
 * - masking: on every line the secret index gives a context (every line a node starts on), in that
 *   context, the three masking outputs agree: `maskSecretWords` shows nothing of a span beyond the documented allowances
 *   (`wordsMayShow`) and hides nothing outside the spans, and `maskSecretText` masks from the first span's
 *   start, to the end of the line when the line holds a keyword's value; the differences the outputs have by design are listed at
 *   `maskingDisagreements`.
 * - respace: the results on the text respaced in each mode (respace.ts) equal the results as written
 *   (location, rule id, passed, level).
 * - lines: the document's line table (`ConfigDocument.lineTable()`) agrees with the tree: every line the
 *   coverage check counts as a statement line is a `statement`, or `free-text` inside a terminated block,
 *   and every childless node whose location spans several lines has a free-text `block`. No exception
 *   applies (`lineTableProblems`).
 *
 * A difference is accepted only when it is listed: scripts/corpus/invariant-exceptions.json for coverage and
 * masking (by vendor and shape), scripts/corpus/respace-exceptions.json for respacing (by rule and vendor).
 * When every check runs, an exception that no fixture and no corpus file needs is stale and fails the run.
 * Prints keys, line numbers, rule ids and shapes; never configuration text. Exits 1 on any failure.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { sanitizeText, type ConfigNode, type VendorSchema } from '@sentriflow/core';
import type { SecretLineContext } from '../../packages/core/src/engine/secrets/spans';
import { diffEntries, type DiffEntry } from './diff-results';
import {
  REPO_ROOT,
  corpusFiles,
  currentSecretMask as secretMask,
  fileResults,
  fixtureFiles,
  hasLineContext,
  loadEngine,
  parseFile,
  type CorpusFile,
  type Engine,
  type FileResults,
  type Parsed,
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

/** A deactivated Junos statement or block (`inactive: name {`), as the parser reads it. */
const INACTIVE = /^inactive:\s/i;

/**
 * Which lines of a brace-layout text are comments beyond the vendor's one-line patterns: the lines of a
 * `/* ... *\/` comment that spans lines, and the body of a deactivated block (`inactive: name {`), which the
 * parser drops whole. Any other comment line that holds a brace (`# see note {`) opens nothing. `line` is
 * the sanitised line; returns what is left of it once comments are removed (empty for a comment line).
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
      if (INACTIVE.test(rest)) commentDepth = Math.max(0, braceBalance(rest));
      return '';
    }
    return rest;
  };
};

/**
 * The statement lines of `text` (0-based), as `lineCoverage` counts them: in the `indent` and `brace`
 * layouts, every line that is not blank, not a comment and not a block ender (in the brace layout, not
 * only braces and semicolons and not inside a comment); none in other layouts. Lines in `skip` are left out.
 */
export function statementLines(
  text: string,
  vendor: Pick<VendorSchema, 'commentPatterns' | 'blockEnders'>,
  inputFormat: string,
  skip: ReadonlySet<number> = new Set()
): number[] {
  if (!LINE_FORMATS.has(inputFormat)) return [];
  const brace = inputFormat === 'brace';
  const uncommented = braceComments(vendor);
  const out: number[] = [];
  textLines(text).forEach((raw, i) => {
    let line = sanitizeText(raw);
    // comment state runs over every line
    if (brace) line = uncommented(line);
    if (skip.has(i) || line === '') return;
    if (vendor.commentPatterns.some((re) => re.test(line))) return;
    if (vendor.blockEnders.some((re) => re.test(line))) return;
    if (brace && BRACE_STRUCTURE.test(line)) return;
    out.push(i);
  });
  return out;
}

/**
 * The statement lines of `text` (0-based) that have no node: no node starts on the line, and it lies inside
 * no childless node over several lines (a free-text block, a value quoted over lines). A section whose
 * location spans its block therefore covers only its own first line; the virtual root is not a node of the
 * text. A statement line is one that, as the parser
 * reads it (`sanitizeText`), is not blank and matches none of the vendor's comment patterns or block
 * enders; in the brace layout a line that is only braces and semicolons, a `/* *\/` comment over several
 * lines and the body of a block opened on a comment line (`inactive: name {`) are not statements either.
 * Lines in `skip` are left out. Only the `indent` and `brace` layouts are checked: a `set` text applies
 * `delete` and `deactivate` lines and merges repeated statements, an `xml` or `flat` text is rebuilt, so
 * there a line need not have a node of its own.
 *
 * Block enders are exempt as the brief for this check says, and some vendors' enders are broad: every
 * RouterOS line that starts with `/` and the FortiGate `next` and `end` lines are never checked.
 */
export function lineCoverage(
  text: string,
  ast: readonly ConfigNode[],
  vendor: Pick<VendorSchema, 'commentPatterns' | 'blockEnders'>,
  inputFormat: string,
  skip: ReadonlySet<number> = new Set()
): number[] {
  const covered = new Set<number>();
  eachNode(ast, (node) => {
    if (node.type === 'virtual_root' || !node.loc) return;
    covered.add(node.loc.startLine);
    if (node.children.length === 0) for (let line = node.loc.startLine + 1; line <= node.loc.endLine; line++) covered.add(line);
  });
  return statementLines(text, vendor, inputFormat, skip).filter((i) => !covered.has(i));
}

/**
 * Where the document's line table disagrees with the tree (the `lines` check), as 0-based lines and a
 * shape: a statement line (`statementLines`) whose kind is neither `statement` nor `free-text` inside a
 * terminated block (`<layout>-<kind>`), and the first line of a childless node over several lines that
 * has no `block` (`multi-line-leaf`). Throws when the engine has no line table.
 */
export function lineTableProblems(
  core: Engine['core'],
  text: string,
  parsed: Parsed,
  vendor: VendorSchema,
  skip: ReadonlySet<number> = new Set()
): Array<{ line: number; shape: string }> {
  const doc = core.ConfigDocument.from({ roots: parsed.ast, text, vendor });
  const table = typeof doc.lineTable === 'function' ? doc.lineTable() : undefined;
  if (!table) throw new InvariantsError('the engine has no line table: run the lines check on an engine that has one');
  const out: Array<{ line: number; shape: string }> = [];
  for (const line of statementLines(text, vendor, parsed.inputFormat, skip)) {
    const kind = table.kind(line);
    if (kind === 'statement' || (kind === 'free-text' && table.blockAt(line)?.block?.terminated === true)) continue;
    out.push({ line, shape: `${parsed.inputFormat}-${kind}` });
  }
  eachNode(parsed.ast, (node) => {
    if (node.type !== 'virtual_root' && node.children.length === 0 && node.loc.endLine > node.loc.startLine && !node.block) {
      out.push({ line: node.loc.startLine, shape: 'multi-line-leaf' });
    }
  });
  return out.sort((a, b) => a.line - b.line);
}

/** The lines a `LINE_TOO_LONG` warning names. */
export const longLines = (warnings: ReadonlyArray<{ code: string; lines: readonly number[] }>): Set<number> =>
  new Set(warnings.filter((w) => w.code === 'LINE_TOO_LONG').flatMap((w) => w.lines));

/**
 * The text the nodes hold (`rawText`), over the text's length. A node that holds its parent's text and
 * starts on its parent's line (a statement cut from that line: a `set` path, a one-line brace block, a
 * one-line XML document) adds nothing, since it holds the same line, not a copy of more text. Every other
 * node adds its text, also a node on a line of its own that holds its parent's text or its block's. The
 * virtual root's placeholder text is not counted.
 */
export function rawTextRatio(text: string, ast: readonly ConfigNode[]): number {
  let total = 0;
  const walk = (nodes: readonly ConfigNode[], parent: ConfigNode | undefined): void => {
    for (const node of nodes) {
      const real = node.type !== 'virtual_root';
      const cut = parent !== undefined && node.rawText === parent.rawText && node.loc?.startLine === parent.loc?.startLine;
      if (real && !cut) total += node.rawText.length;
      walk(node.children, real ? node : undefined);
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
  /** `maskSecretWords` shows a piece, or part of one, of a span that no allowance lets it show (`wordsMayShow`). */
  | 'words-show-span'
  /** `maskSecretWords` masks a piece that is no piece of any span on the line. */
  | 'words-hide-outside-spans'
  /** As `words-hide-outside-spans`, the pieces being the Junos `## SECRET-DATA` marker after a value. */
  | 'words-hide-secret-data-marker'
  /** As `words-hide-outside-spans`, the pieces being the closing tag of an XML element on the line (`</name>`). */
  | 'words-hide-closing-tag'
  /** `maskSecretText` left the line unchanged although it has a span. */
  | 'span-without-text'
  /** `maskSecretText` changed the line before its first span. */
  | 'text-before-span'
  /** `maskSecretText` does not mask from the first span's start. */
  | 'text-after-span'
  /** `maskSecretText` does not mask to the end of a line that holds a keyword's value (`secretValueOffset` finds one). */
  | 'text-not-to-end'
  /** `maskSecretText` changed a line that has no span, other than by masking it from some point to its end. */
  | 'text-without-span';

export interface MaskingDisagreement {
  /** 0-based. */
  line: number;
  shape: MaskingShape;
}

/**
 * The characters between the pieces the word masker masks one by one (whitespace, quotes, `\`, `;`, `,`,
 * brackets, `<`, `>`, `=`): a value's piece is masked, the separators around it are kept. A copy of the
 * class of `PIECE_SPLIT` in packages/core/src/engine/secrets/keywords.ts, which a test compares with it; one
 * constant for every corpus script.
 */
export const PIECE_SEPARATOR_CLASS = String.raw`\s"'` + '`' + String.raw`\\;,{}[\]()<>=`;
export const PIECE_SEPARATORS = new RegExp(`[${PIECE_SEPARATOR_CLASS}]+`);
const PIECE = new RegExp(`[^${PIECE_SEPARATOR_CLASS}]+`, 'g');

const piecesOf = (text: string): string[] => text.split(PIECE_SEPARATORS).filter((p) => p !== '');

/**
 * How often each piece of `text` is shown. The mask is a separator too: what is left of a piece around it
 * is shown (`Exa****` shows `Exa`), so a masker that keeps part of a secret shows that part. So is `|`,
 * which joins a node's words in one piece of a message (`[a|****|priv|b]`): masking a second word there
 * leaves the same words shown, not a new piece `|priv|`.
 */
export const shownPieces = (text: string, mask: string): Map<string, number> => {
  const counts = new Map<string, number>();
  for (const piece of piecesOf(text)) {
    for (const part of piece.split(mask)) {
      for (const word of part.split('|')) if (word !== '') counts.set(word, (counts.get(word) ?? 0) + 1);
    }
  }
  return counts;
};

/** Pieces the word masker never takes for a secret: words that are not values, and placeholders a sanitiser leaves. */
const NEVER_SECRET: ReadonlySet<string> = new Set(['key', 'community', 'passphrase', 'auth', 'priv', 'redacted', 'removed', 'hidden', 'sanitized', 'sanitised']);
/** A word that names a secret: the word masker reads it as a keyword, not as a value. */
const SECRET_NAME = /^(?:password|passwd|secret)$|-(?:secret|password|passwd|passphrase|key)$/;

/**
 * Whether the word masker may show a piece of a secret value, by the allowances its design documents
 * (engine/secrets/keywords.ts, `addPieces` and `isNotSecretPiece`), stated here and not asked of the masker:
 * a piece shorter than three characters; a number shorter than four digits; a placeholder (`xxx`, `***`);
 * a word that is never a value (`community`, `passphrase`, `removed`, ...); a word that names a secret
 * (`password`, `secret`, a word ending in `-secret`, `-password` or `-key`).
 */
export const wordsMayShow = (piece: string): boolean => {
  const p = piece.toLowerCase();
  return (
    p.length < 3 || /^\d{1,3}$/.test(p) || /^(?:x{3,}|\*+)$/.test(p) || NEVER_SECRET.has(p) || SECRET_NAME.test(p)
  );
};

/** The shape of pieces `maskSecretWords` hides outside every span (lower case), on `line`. */
export const hiddenShape = (pieces: readonly string[], line: string): MaskingShape => {
  if (pieces.every((p) => p === 'secret-data' || p === '##')) return 'words-hide-secret-data-marker';
  const lower = line.toLowerCase();
  if (pieces.every((p) => /^\/[a-z][\w.:-]*$/.test(p) && lower.includes(`<${p}>`))) return 'words-hide-closing-tag';
  return 'words-hide-outside-spans';
};

/** The line as the word masker should print it given the spans: each piece of a span masked unless `wordsMayShow`. */
const expectedWords = (line: string, spans: ReadonlyArray<{ start: number; end: number }>, mask: string): string => {
  let out = '';
  let at = 0;
  for (const span of spans) {
    out += line.slice(at, span.start);
    out += line.slice(span.start, span.end).replace(PIECE, (piece) => (wordsMayShow(piece) ? piece : mask));
    at = span.end;
  }
  return out + line.slice(at);
};

/**
 * The disagreements of the three masking outputs on every line the engine's secret index gives a context
 * (`contexts`, from `Engine.lineContexts`; `hasLineContext`: every line a node starts on), each line in that
 * context. `lines` are the source lines (`textLines`); `masker` is the secret masker checked, by default this
 * repository's.
 *
 * `maskSecretWords` (W) must show no piece, or part of a piece, that the spans of `secretSpans` (S) hide,
 * and hide no piece that is not a piece of some span. `maskSecretText` (T) must keep the line before the
 * first span and mask from there, to the end of the line when the line holds a keyword's value
 * (`secretValueOffset`, whatever the value is: a word, a hash, a blob; not on a line whose only secrets are
 * URL passwords and XML elements, which the offset covers too); with no span it must leave the line
 * unchanged. Allowed by design, and not reported:
 * - W works piece by piece: it keeps the separators inside a value (`****=`, `"****{x}"`), shows the
 *   pieces `wordsMayShow` allows, and masks a secret piece wherever it occurs on the line, also outside
 *   the span it was found in.
 * - A blob, URL password or XML element found outside a keyword's value is masked where it stands, so T
 *   goes on after it.
 * - T masks a quoted value whole, from its opening quote; S leaves the quotes outside the span.
 * - On a line that is all part of another secret's value (`whole`), T masks every piece where it stands
 *   and keeps the separators (`****;`), so it need not end in the mask; `text-not-to-end` is reported
 *   there when T shows a piece more often than the spans leave it shown, as for W.
 * - T fails closed: with no span it may still mask the line from some point to its end (an empty quoted
 *   value, a block opened after a bare secret keyword, armored key text, the options after a default
 *   SNMP community name, which T masks and S leaves out).
 */
export function maskingDisagreements(
  contexts: ReadonlyMap<number, SecretLineContext>,
  lines: readonly string[],
  masker: SecretMaskModule = secretMask
): MaskingDisagreement[] {
  const mask = masker.SECRET_MASK;
  const out: MaskingDisagreement[] = [];
  for (const index of [...contexts.keys()].sort((a, b) => a - b)) {
    const line = lines[index];
    const context = contexts.get(index);
    if (line === undefined || !context || !hasLineContext(context)) continue;
    const spans = masker.secretSpans(line, context);
    const report = (shape: MaskingShape): void => {
      out.push({ line: index, shape });
    };

    // W against S, piece by piece
    const words = shownPieces(masker.maskSecretWords(line, context), mask);
    const expected = shownPieces(expectedWords(line, spans, mask), mask);
    const secret = new Set(spans.flatMap((s) => piecesOf(line.slice(s.start, s.end)).map((p) => p.toLowerCase())));
    let shows = false;
    const hidden: string[] = [];
    for (const [piece, n] of words) if (n > (expected.get(piece) ?? 0)) shows = true;
    for (const [piece, n] of expected) {
      if (n > (words.get(piece) ?? 0) && !secret.has(piece.toLowerCase())) hidden.push(piece.toLowerCase());
    }
    if (shows) report('words-show-span');
    if (hidden.length > 0) report(hiddenShape(hidden, line));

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
    // a line whose secrets are all URL passwords and XML elements holds no keyword's value: T masks each where it
    // stands, and the value offset, which covers every secret, starts at the first
    const found = spans.every((s) => s.kind === 'url-password' || s.kind === 'xml');
    // a line that is all part of another secret's value: T masks every piece where it stands and keeps the
    // separators (`****;`), so it need not end in the mask, and shows no piece the spans hide
    if (context.whole === true) {
      const text = shownPieces(masked, mask);
      if ([...text].some(([piece, n]) => n > (expected.get(piece) ?? 0))) report('text-not-to-end');
    } else if (!found && masker.secretValueOffset(line, context) >= 0 && !masked.endsWith(mask)) report('text-not-to-end');
  }
  return out;
}

/**
 * `maskingDisagreements` as lines, `<1-based line> <shape>`: empty when the three outputs agree.
 * `masker` defaults to this repository's secret masker.
 */
export function maskingAgreement(contexts: ReadonlyMap<number, SecretLineContext>, lines: readonly string[], masker: SecretMaskModule = secretMask): string[] {
  return maskingDisagreements(contexts, lines, masker).map((d) => `${d.line + 1} ${d.shape}`);
}

// ---------------------------------------------------------------------------
// The checks over fixtures and corpus

export type CheckName = 'size' | 'coverage' | 'masking' | 'respace' | 'lines';
export const CHECKS: readonly CheckName[] = ['size', 'coverage', 'masking', 'respace', 'lines'];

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
  /** Lines the line table was checked on, and the disagreements found (`lineTableProblems`). */
  tableLines: number;
  tableProblems: number;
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
      tableLines: 0,
      tableProblems: 0,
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
    const contexts = engine.lineContexts(parsed.ast, file.text, file.vendor);
    for (const context of contexts.values()) if (hasLineContext(context)) counts.maskingLines++;
    for (const d of maskingDisagreements(contexts, textLines(file.text), engine.secretMask)) {
      if (excepted('masking', d.shape)) counts.disagreementsExcepted++;
      else {
        counts.disagreements++;
        find('masking', d.line + 1, d.shape);
      }
    }
  }
  if (checks.has('lines')) {
    counts.tableLines += textLines(file.text).length;
    for (const p of lineTableProblems(engine.core, file.text, parsed, engine.core.getVendor(file.vendor), longLines(parsed.warnings))) {
      counts.tableProblems++;
      find('lines', p.line + 1, p.shape);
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

/** The command's exit code: 1 when no corpus file was read, a difference is not listed, or an exception is stale. */
export const invariantsExitCode = (corpusFiles: number, failures: number, stale: number): number =>
  corpusFiles === 0 || failures > 0 || stale > 0 ? 1 : 0;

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
  if (checks.has('lines')) parts.push(`lines ${c.tableProblems} disagreements on ${c.tableLines} lines`);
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
  process.exitCode = invariantsExitCode(corpus.length, run.findings.length, stale.length);
}

if (import.meta.main) await main();
