#!/usr/bin/env bun
/**
 * Sanitiser parity over the corpus: sanitising a configuration
 * must not change what the engine says about it.
 *
 *   bun scripts/corpus/fetch.ts      # first
 *   bun scripts/corpus/sanitize-parity.ts [--cache .corpus-cache] [--only id1,id2]
 *
 * For every corpus file (the fetched sources, and the community configs kept in this repository under
 * tests/fixtures/community), and every fixture of this repository, in both modes (`keep-text` and the default): vendor detection (id and
 * confidence) and the failed findings, as `ruleId|startLine` pairs, are compared before and after
 * `sanitizeConfig`. Prints one line per difference and exits 1 when a difference is not listed in
 * tests/fixtures/sanitize/parity-exceptions.json. A printed line holds a source id, a path, rule
 * ids and line numbers; never configuration text.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'fs';
import { join, resolve } from 'path';
import { Glob } from 'bun';
import {
  detectVendorWithConfidence,
  getVendor,
  isValidVendor,
  sanitizeConfig,
  scan,
  type IRule,
} from '@sentriflow/core';
import { parseArgs } from './args';
import { isPathSource, parseManifest, sourceFiles, sourceRoot, type CorpusManifest, type CorpusSource } from './manifest';
import { loadCorpusRules } from './rules';

export type ParityMode = 'keep-text' | 'default';
export const PARITY_MODES: readonly ParityMode[] = ['keep-text', 'default'];

export interface ParityDiff {
  source: string;
  path: string;
  mode: ParityMode;
  /** Present when detection changed: `<vendor id>/<confidence>`, or null when no vendor is detected. */
  detection?: { before: string | null; after: string | null };
  /** `ruleId|startLine` pairs found only before, and only after, sanitising. */
  onlyBefore: string[];
  onlyAfter: string[];
}

export interface ParityExceptions {
  /** Rules that read free text: their findings are left out in `default` mode, on both sides. */
  textRules: Array<{ ruleId: string; reason: string }>;
  /** Single files whose difference is accepted; the last resort. */
  files: Array<{ source: string; path: string; mode: ParityMode; reason: string }>;
}

export class ParityExceptionsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ParityExceptionsError';
  }
}

const REPO_ROOT = join(import.meta.dir, '..', '..');
export const EXCEPTIONS_FILE = join(REPO_ROOT, 'tests', 'fixtures', 'sanitize', 'parity-exceptions.json');

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (o: Record<string, unknown>, key: string, where: string): string => {
  const v = o[key];
  if (typeof v !== 'string' || v.trim() === '') throw new ParityExceptionsError(`${where}: "${key}" must be a non-empty string`);
  return v;
};

/** Validate the exceptions file; every exception needs a reason. */
export function parseExceptions(raw: unknown): ParityExceptions {
  if (!isRecord(raw) || !Array.isArray(raw['textRules']) || !Array.isArray(raw['files'])) {
    throw new ParityExceptionsError('exceptions must have "textRules" and "files" lists');
  }
  const textRules = raw['textRules'].map((r: unknown, i) => {
    if (!isRecord(r)) throw new ParityExceptionsError(`textRules[${i}] must be an object`);
    return { ruleId: text(r, 'ruleId', `textRules[${i}]`), reason: text(r, 'reason', `textRules[${i}]`) };
  });
  const files = raw['files'].map((f: unknown, i) => {
    if (!isRecord(f)) throw new ParityExceptionsError(`files[${i}] must be an object`);
    const mode = text(f, 'mode', `files[${i}]`);
    if (mode !== 'keep-text' && mode !== 'default') throw new ParityExceptionsError(`files[${i}]: "mode" must be "keep-text" or "default"`);
    return { source: text(f, 'source', `files[${i}]`), path: text(f, 'path', `files[${i}]`), mode: mode as ParityMode, reason: text(f, 'reason', `files[${i}]`) };
  });
  return { textRules, files };
}

export const loadExceptions = (): ParityExceptions => parseExceptions(JSON.parse(readFileSync(EXCEPTIONS_FILE, 'utf8')));

// ---------------------------------------------------------------------------

/** What the engine says about one text. */
interface Observation {
  detection: string | null;
  /** Failed findings as `ruleId|startLine`, sorted. */
  findings: string[];
}

/** Stands for the findings of a text the parser, or the sanitiser, could not read. */
const PARSE_CRASH = '<parse-crash>|0';
const SANITIZE_ERROR = '<sanitize-error>|0';

const observe = (content: string, vendor: string, rules: readonly IRule[]): Observation => {
  const detected = detectVendorWithConfidence(content);
  const detection = detected.vendor ? `${detected.vendor.id}/${detected.confidence}` : null;
  if (!isValidVendor(vendor)) return { detection, findings: [] };
  const findings: string[] = [];
  try {
    // The corpus rule list of the vendor as given (NX-OS also runs the IOS rules), no suppressions
    const scanned = scan(content, { vendor: getVendor(vendor), rules: { forVendor: () => rules }, suppressions: false });
    for (const result of scanned.results) {
      if (!result.passed) findings.push(`${result.ruleId}|${result.loc?.startLine ?? -1}`);
    }
  } catch {
    findings.push(PARSE_CRASH);
  }
  return { detection, findings: findings.sort() };
};

/** The pairs of `a` that `b` lacks, counting repeats. */
const minus = (a: readonly string[], b: readonly string[]): string[] => {
  const left = new Map<string, number>();
  for (const pair of b) left.set(pair, (left.get(pair) ?? 0) + 1);
  const out: string[] = [];
  for (const pair of a) {
    const n = left.get(pair) ?? 0;
    if (n > 0) left.set(pair, n - 1);
    else out.push(pair);
  }
  return out;
};

const ruleOf = (pair: string): string => pair.slice(0, pair.lastIndexOf('|'));

export type FileParity = Omit<ParityDiff, 'source' | 'path'>;

const difference = (before: Observation, after: Observation, mode: ParityMode): FileParity | null => {
  const onlyBefore = minus(before.findings, after.findings);
  const onlyAfter = minus(after.findings, before.findings);
  const same = before.detection === after.detection;
  if (same && onlyBefore.length === 0 && onlyAfter.length === 0) return null;
  return { mode, ...(same ? {} : { detection: { before: before.detection, after: after.detection } }), onlyBefore, onlyAfter };
};

/**
 * The difference between what the engine says about two texts, read as `vendor`: detection (id and
 * confidence, preflight A8) and the failed findings. Null when there is none. `parityOf` is this
 * comparison of a text with its sanitised form.
 */
export function parityBetween(before: string, after: string, vendor: string, rules: readonly IRule[], mode: ParityMode): FileParity | null {
  return difference(observe(before, vendor, rules), observe(after, vendor, rules), mode);
}

/** The difference before any exception; null when there is none. A vendor that is not a platform id (`unsupported`) compares detection only. */
export function rawParityOf(content: string, vendor: string, rules: readonly IRule[], mode: ParityMode): FileParity | null {
  const before = observe(content, vendor, rules);
  let after: Observation;
  try {
    const options = isValidVendor(vendor) ? { vendorId: vendor, keepText: mode === 'keep-text' } : { keepText: mode === 'keep-text' };
    after = observe(sanitizeConfig(content, options).text, vendor, rules);
  } catch {
    after = { detection: before.detection, findings: [SANITIZE_ERROR] };
  }
  return difference(before, after, mode);
}

/** `diff` without the findings of the text rules (`default` mode only); null when nothing is left. */
export const withoutTextRules = (diff: FileParity, skip: ReadonlySet<string>): FileParity | null => {
  if (diff.mode !== 'default') return diff;
  const onlyBefore = diff.onlyBefore.filter((p) => !skip.has(ruleOf(p)));
  const onlyAfter = diff.onlyAfter.filter((p) => !skip.has(ruleOf(p)));
  if (!diff.detection && onlyBefore.length === 0 && onlyAfter.length === 0) return null;
  return { ...diff, onlyBefore, onlyAfter };
};

/**
 * Compares vendor detection and the failed findings of `content` before and after sanitising it as
 * `vendor`. In `default` mode the findings of `exceptions.textRules` are left out on both sides.
 * Null when nothing differs.
 */
export function parityOf(content: string, vendor: string, rules: IRule[], mode: ParityMode, exceptions: ParityExceptions): FileParity | null {
  const raw = rawParityOf(content, vendor, rules, mode);
  return raw ? withoutTextRules(raw, new Set(exceptions.textRules.map((r) => r.ruleId))) : null;
}

// ---------------------------------------------------------------------------
// The corpus

export interface ParityRun {
  /** Files compared (each in both modes). */
  files: number;
  /** Of those, complete device configurations of a supported platform (what docs/corpus-summary.json counts). */
  deviceFiles: number;
  /** Differences no exception covers. */
  diffs: ParityDiff[];
  /** Differences a `files` exception covers. */
  excepted: ParityDiff[];
  /** Text rules that hid a finding, and `files` exceptions (`source\0path\0mode`) that hid a difference: the ones still needed. */
  used: Set<string>;
}

export const fileKey = (source: string, path: string, mode: ParityMode): string => `${source}\u0000${path}\u0000${mode}`;

export const emptyRun = (): ParityRun => ({ files: 0, deviceFiles: 0, diffs: [], excepted: [], used: new Set() });

/** The exceptions as lookups, built once per run. */
export interface ExceptionIndex {
  textRules: ReadonlySet<string>;
  /** `fileKey` of every `files` entry. */
  files: ReadonlySet<string>;
}

export const indexExceptions = (exceptions: ParityExceptions): ExceptionIndex => ({
  textRules: new Set(exceptions.textRules.map((r) => r.ruleId)),
  files: new Set(exceptions.files.map((f) => fileKey(f.source, f.path, f.mode))),
});

/** Compares one text in both modes and adds the outcome to `run`. */
export function addFile(run: ParityRun, source: string, path: string, content: string, vendor: string, rules: readonly IRule[], index: ExceptionIndex): void {
  run.files++;
  const { textRules, files: excepted } = index;
  for (const mode of PARITY_MODES) {
    const raw = rawParityOf(content, vendor, rules, mode);
    if (!raw) continue;
    if (mode === 'default') {
      for (const pair of [...raw.onlyBefore, ...raw.onlyAfter]) if (textRules.has(ruleOf(pair))) run.used.add(ruleOf(pair));
    }
    const diff = withoutTextRules(raw, textRules);
    if (!diff) continue;
    const key = fileKey(source, path, mode);
    if (excepted.has(key)) {
      run.used.add(key);
      run.excepted.push({ source, path, ...diff });
    } else {
      run.diffs.push({ source, path, ...diff });
    }
  }
}

/** Every file of one source, compared in both modes. Empty and binary files are skipped, as in run.ts. */
export function sourceParity(source: CorpusSource, root: string, rulesByVendor: ReadonlyMap<string, IRule[]>, exceptions: ParityExceptions): ParityRun {
  const run = emptyRun();
  const index = indexExceptions(exceptions);
  for (const set of source.sets) {
    const rules = rulesByVendor.get(set.vendor) ?? [];
    for (const rel of sourceFiles(source, root, set)) {
      const full = join(root, rel);
      if (statSync(full).size === 0) continue;
      const buf = readFileSync(full);
      if (buf.includes(0)) continue;
      addFile(run, source.id, rel, buf.toString('utf8'), set.vendor, rules, index);
      if (set.kind === 'device' && isValidVendor(set.vendor)) run.deviceFiles++;
    }
  }
  return run;
}

/** Source ids of the repository's own fixtures; no `files` exception may name them. */
export const CORE_FIXTURES = 'core-fixtures';
export const SITE_FIXTURES = 'site-fixtures';

/**
 * The repository's own fixtures, compared like a corpus source: every file of
 * packages/core/test/fixtures/<vendor-id>/ as that platform, and every tests/fixtures/site/**\/*.cfg
 * as the platform it is detected as. They are always there, so a text rule only they need is not stale.
 */
export function fixtureParity(rulesByVendor: ReadonlyMap<string, IRule[]>, exceptions: ParityExceptions): { name: string; run: ParityRun }[] {
  const out: { name: string; run: ParityRun }[] = [];
  const index = indexExceptions(exceptions);
  const core = join(REPO_ROOT, 'packages', 'core', 'test', 'fixtures');
  for (const dir of readdirSync(core, { withFileTypes: true })) {
    if (!dir.isDirectory() || !isValidVendor(dir.name)) continue;
    const run = emptyRun();
    for (const file of readdirSync(join(core, dir.name), { withFileTypes: true })) {
      if (!file.isFile()) continue;
      const content = readFileSync(join(core, dir.name, file.name), 'utf8');
      addFile(run, CORE_FIXTURES, `${dir.name}/${file.name}`, content, dir.name, rulesByVendor.get(dir.name) ?? [], index);
    }
    out.push({ name: `packages/core/test/fixtures/${dir.name}`, run });
  }
  const site = join(REPO_ROOT, 'tests', 'fixtures', 'site');
  const run = emptyRun();
  for (const rel of [...new Glob('**/*.cfg').scanSync({ cwd: site, onlyFiles: true })].sort()) {
    const content = readFileSync(join(site, rel), 'utf8');
    // an undetected sample is compared for detection only, and stays undetected
    const vendor = detectVendorWithConfidence(content).vendor?.id ?? 'unsupported';
    addFile(run, SITE_FIXTURES, rel, content, vendor, rulesByVendor.get(vendor) ?? [], index);
  }
  out.push({ name: 'tests/fixtures/site', run });
  return out;
}

/** Exceptions that hid nothing in `runs`: stale, to be removed. */
export function staleExceptions(exceptions: ParityExceptions, runs: readonly ParityRun[]): string[] {
  const used = new Set<string>();
  for (const run of runs) for (const key of run.used) used.add(key);
  return [
    ...exceptions.textRules.filter((r) => !used.has(r.ruleId)).map((r) => `textRules: ${r.ruleId}`),
    ...exceptions.files.filter((f) => !used.has(fileKey(f.source, f.path, f.mode))).map((f) => `files: ${f.source} ${f.path} (${f.mode})`),
  ];
}

/** One line for a difference: where, and which rule ids at which lines. Never configuration text. */
export function formatDiff(diff: ParityDiff): string {
  const parts = [`${diff.source} ${diff.path} [${diff.mode}]`];
  if (diff.detection) parts.push(`detection ${diff.detection.before ?? 'none'} -> ${diff.detection.after ?? 'none'}`);
  if (diff.onlyBefore.length > 0) parts.push(`only before: ${diff.onlyBefore.join(' ')}`);
  if (diff.onlyAfter.length > 0) parts.push(`only after: ${diff.onlyAfter.join(' ')}`);
  return parts.join('; ');
}

export const loadManifest = async (path = join(import.meta.dir, 'corpus.json')): Promise<CorpusManifest> => parseManifest(await Bun.file(path).json());

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const args = parseArgs(argv);
  const fromEnv = process.env['SENTRIFLOW_CORPUS_CACHE'];
  const cache = resolve(!argv.includes('--cache') && fromEnv ? fromEnv : args.cache);
  const manifest = await loadManifest(args.manifest);
  const exceptions = loadExceptions();
  const rules = await loadCorpusRules();

  const runs: ParityRun[] = [];
  let fixtureFiles = 0;
  for (const { run } of fixtureParity(rules.byVendor, exceptions)) {
    runs.push(run);
    fixtureFiles += run.files;
    for (const diff of run.diffs) console.log(formatDiff(diff));
  }
  let files = 0;
  let deviceFiles = 0;
  let sources = 0;
  let open = 0;
  for (const source of manifest.sources) {
    if (args.only && !args.only.has(source.id)) continue;
    const root = sourceRoot(source, cache, REPO_ROOT);
    if (!existsSync(root)) {
      console.log(`skip ${source.id}: not fetched`);
      continue;
    }
    const run = sourceParity(source, root, rules.byVendor, exceptions);
    runs.push(run);
    files += run.files;
    deviceFiles += run.deviceFiles;
    // a source kept in the repository (the community configs) counts once it holds a file, as in run.ts
    if (!isPathSource(source) || run.files > 0) sources++;
    for (const diff of run.diffs) console.log(formatDiff(diff));
    for (const diff of run.excepted) console.log(`excepted: ${formatDiff(diff)}`);
  }
  // a partial run cannot tell whether an exception is still needed
  const stale = args.only ? [] : staleExceptions(exceptions, runs);
  for (const line of stale) console.log(`stale exception, ${line}`);
  for (const run of runs) open += run.diffs.length;
  console.log(
    `\n${files} corpus files (${deviceFiles} device files) from ${sources} sources and ${fixtureFiles} repository fixtures ` +
      `compared in ${PARITY_MODES.length} modes: ${open} differences, ${runs.reduce((n, r) => n + r.excepted.length, 0)} excepted, ${stale.length} stale exceptions`
  );
  if (files === 0) console.error('no corpus files were compared: run scripts/corpus/fetch.ts first');
  if (files === 0 || open > 0 || stale.length > 0) process.exitCode = 1;
}

if (import.meta.main) await main();
