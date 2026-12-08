#!/usr/bin/env bun
/**
 * Compares two outputs of full-results.ts.
 *
 *   bun scripts/corpus/diff-results.ts <a.jsonl> <b.jsonl> [--fields results|tree|all] [--respaced] [--ignore words,block,placedBy,lastLine]
 *
 * `results` compares every result of every file (rule id, passed, level, location, node id, message) in
 * engine order; `tree` the tree hash, the parser warnings and the input format; `all` both. With
 * `--respaced` (b is the respaced text of a) the location, rule id, passed and level of each result are
 * compared and its texts (node id, message) are not, since they quote the respaced line; of the tree,
 * only the warnings and the input format are compared, since a respaced tree holds respaced text. A file
 * whose parse threw on either side (tree hash `crashed:<error name>`) is one `crashed` difference, never
 * identical, even when both sides threw alike. Prints one line per difference
 * (key, rule id, 1-based line, kind) and a count; exits 1 when there is a difference. Never prints
 * configuration text. With `--ignore <fields>` (a comma list of `words`, `block`, `placedBy` and `lastLine`) the tree
 * hashes compared leave out those fields of every node: each side's `treeHashIgnoring[<fields>]`
 * (`full-results.ts --ignore <fields>`, the same list), or its tree hash when it has none (an output
 * written without the flag, as by an engine whose nodes have none of those fields).
 *
 * Either side may also be the JSON object `full-results.ts --files` writes (`{ "<vendor id>/<file>": "<tree
 * hash>" }`): each entry is then a file with its tree hash and no results, so `--fields tree` compares the
 * hashes (written with or without `--ignore`, as the run that wrote them chose).
 */

import { readFileSync } from 'fs';
import { fromJsonl, isCrashHash, isIgnoreList, IGNORABLE_FIELDS, type FileResults } from './full-results';

/**
 * The files of one output: the JSON lines of a results run, or the JSON object of tree hashes of a
 * `--files` run, read as files keyed `fixtures:<vendor id>/<file>` with that hash and no results.
 */
export function readOutput(text: string): FileResults[] {
  const trimmed = text.trimStart();
  if (trimmed.startsWith('{') && !trimmed.startsWith('{"key"')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && Object.values(parsed).every((v) => typeof v === 'string')) {
      return Object.entries(parsed as Record<string, string>)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([rel, treeHash]) => ({ key: `fixtures:${rel}`, vendor: rel.split('/')[0] ?? '', inputFormat: '', treeHash, warnings: [], results: [] }));
    }
  }
  return fromJsonl(text);
}

export type DiffFields = 'results' | 'tree' | 'all';

/**
 * What differs: `missing` a result of a that b lacks, `extra` a result of b that a lacks (each with
 * `failed` or `passed`), `order` the same results in another order, `tree`, `warnings` or
 * `input-format` of a file, `file-missing` or `file-extra` a whole file, `crashed` a file whose parse
 * threw on either side.
 */
export type DiffKind =
  | 'missing:failed'
  | 'missing:passed'
  | 'extra:failed'
  | 'extra:passed'
  | 'order'
  | 'tree'
  | 'warnings'
  | 'input-format'
  | 'file-missing'
  | 'file-extra'
  | 'crashed';

export interface DiffEntry {
  key: string;
  vendor: string;
  /** Empty for a difference of the whole file. */
  ruleId: string;
  /** 1-based; 0 when the result has no location or the difference is the whole file's. */
  line: number;
  kind: DiffKind;
}

type Result = FileResults['results'][number];

const signature = (r: Result, respaced: boolean): string =>
  respaced
    ? JSON.stringify([r.ruleId, r.passed, r.level, r.loc])
    : JSON.stringify([r.ruleId, r.passed, r.level, r.loc, r.nodeId, r.message]);

const lineOf = (r: Result): number => (r.loc ? r.loc.startLine + 1 : 0);

/** The results of `a` that `b` lacks, counting repeats. */
const minus = (a: readonly Result[], b: readonly Result[], respaced: boolean): Result[] => {
  const left = new Map<string, number>();
  for (const r of b) {
    const s = signature(r, respaced);
    left.set(s, (left.get(s) ?? 0) + 1);
  }
  const out: Result[] = [];
  for (const r of a) {
    const s = signature(r, respaced);
    const n = left.get(s) ?? 0;
    if (n > 0) left.set(s, n - 1);
    else out.push(r);
  }
  return out;
};

/** The tree hash compared: with `ignore` (a comma list of node fields), the one without them when the output has it. */
const treeHashFor = (f: FileResults, ignore: string | undefined): string =>
  (ignore ? f.treeHashIgnoring?.[ignore] : undefined) ?? f.treeHash;

const compareFile = (
  a: FileResults,
  b: FileResults,
  fields: DiffFields,
  respaced: boolean,
  out: DiffEntry[],
  ignore?: string
): void => {
  const file = (kind: DiffKind): void => {
    out.push({ key: a.key, vendor: a.vendor, ruleId: '', line: 0, kind });
  };
  // a crash has no tree and no result to compare: it is a difference, whatever the other side did
  if (isCrashHash(a.treeHash) || isCrashHash(b.treeHash)) {
    file('crashed');
    return;
  }
  if (fields !== 'results') {
    // a respaced tree holds the respaced text, so only its shape (warnings, input format) is compared
    if (!respaced && treeHashFor(a, ignore) !== treeHashFor(b, ignore)) file('tree');
    if (JSON.stringify(a.warnings) !== JSON.stringify(b.warnings)) file('warnings');
    if (a.inputFormat !== b.inputFormat) file('input-format');
  }
  if (fields === 'tree') return;
  const missing = minus(a.results, b.results, respaced);
  const extra = minus(b.results, a.results, respaced);
  for (const r of missing) {
    out.push({ key: a.key, vendor: a.vendor, ruleId: r.ruleId, line: lineOf(r), kind: r.passed ? 'missing:passed' : 'missing:failed' });
  }
  for (const r of extra) {
    out.push({ key: a.key, vendor: a.vendor, ruleId: r.ruleId, line: lineOf(r), kind: r.passed ? 'extra:passed' : 'extra:failed' });
  }
  if (missing.length === 0 && extra.length === 0) {
    const order = a.results.findIndex((r, i) => {
      const other = b.results[i];
      return !other || signature(r, respaced) !== signature(other, respaced);
    });
    const first = a.results[order];
    if (order >= 0 && first) out.push({ key: a.key, vendor: a.vendor, ruleId: first.ruleId, line: lineOf(first), kind: 'order' });
  }
};

/** Every difference between two outputs, files matched by key, in key order. */
export function diffEntries(
  a: readonly FileResults[],
  b: readonly FileResults[],
  fields: DiffFields,
  respaced = false,
  ignore?: string
): DiffEntry[] {
  const byKey = new Map(b.map((f) => [f.key, f]));
  const out: DiffEntry[] = [];
  const seen = new Set<string>();
  for (const fa of a) {
    seen.add(fa.key);
    const fb = byKey.get(fa.key);
    if (!fb) out.push({ key: fa.key, vendor: fa.vendor, ruleId: '', line: 0, kind: 'file-missing' });
    else compareFile(fa, fb, fields, respaced, out, ignore);
  }
  for (const fb of b) {
    if (!seen.has(fb.key)) out.push({ key: fb.key, vendor: fb.vendor, ruleId: '', line: 0, kind: 'file-extra' });
  }
  return out;
}

export const formatEntry = (e: DiffEntry): string => `${e.key} ${e.ruleId || '-'} ${e.line} ${e.kind}`;

/** One line per difference: key, rule id (`-` for the whole file), 1-based line (0 for none), kind. */
export function diffResults(
  a: FileResults[],
  b: FileResults[],
  fields: 'results' | 'tree' | 'all',
  respaced?: boolean,
  ignore?: string
): string[] {
  return diffEntries(a, b, fields, respaced ?? false, ignore).map(formatEntry);
}

/** What the command prints last, and its exit code: 1 on a difference, and when neither side holds a file. */
export function diffVerdict(a: readonly FileResults[], b: readonly FileResults[], differences: number): { line: string; code: number } {
  const results = a.reduce((n, f) => n + f.results.length, 0);
  if (a.length === 0 && b.length === 0) return { line: 'no files on either side: nothing was compared', code: 1 };
  if (differences === 0) return { line: `identical: ${a.length} files, ${results} results`, code: 0 };
  return { line: `${differences} differences: ${a.length} files, ${results} results`, code: 1 };
}

export class DiffArgsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DiffArgsError';
  }
}

export function parseDiffArgs(argv: string[]): { a: string; b: string; fields: DiffFields; respaced: boolean; ignore?: string } {
  const files: string[] = [];
  let fields: DiffFields = 'all';
  let respaced = false;
  let ignore: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? '';
    if (arg === '--respaced') respaced = true;
    else if (arg === '--fields') {
      const value = argv[++i];
      if (value !== 'results' && value !== 'tree' && value !== 'all') throw new DiffArgsError('--fields must be results, tree or all');
      fields = value;
    } else if (arg === '--ignore') {
      const value = argv[++i];
      if (value === undefined || !isIgnoreList(value)) throw new DiffArgsError(`--ignore takes a comma list of ${IGNORABLE_FIELDS.join(', ')}`);
      ignore = value;
    } else if (arg.startsWith('--')) throw new DiffArgsError(`unknown option: ${arg}`);
    else files.push(arg);
  }
  const [a, b] = files;
  if (files.length !== 2 || a === undefined || b === undefined) throw new DiffArgsError('usage: diff-results.ts <a.jsonl> <b.jsonl> [--fields results|tree|all] [--respaced] [--ignore words,block,placedBy,lastLine]');
  return ignore ? { a, b, fields, respaced, ignore } : { a, b, fields, respaced };
}

function main(): void {
  const args = parseDiffArgs(process.argv.slice(2));
  const a = readOutput(readFileSync(args.a, 'utf8'));
  const b = readOutput(readFileSync(args.b, 'utf8'));
  const lines = diffResults(a, b, args.fields, args.respaced, args.ignore);
  for (const line of lines) console.log(line);
  const verdict = diffVerdict(a, b, lines.length);
  console.log(verdict.line);
  process.exitCode = verdict.code;
}

if (import.meta.main) main();
