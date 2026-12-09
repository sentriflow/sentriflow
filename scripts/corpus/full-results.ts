#!/usr/bin/env bun
/**
 * Full results of every corpus file, for a byte-for-byte comparison of two engines.
 *
 *   bun scripts/corpus/full-results.ts [--root <engine checkout>] [--cache .corpus-cache] --out <file.jsonl>
 *                                      [--respace double|tab|mixed] [--only id1,id2] [--cross-vendor]
 *                                      [--ignore words,block,placedBy,lastLine] [--via engine|scan]
 *   bun scripts/corpus/full-results.ts --files <dir> [--root <engine checkout>] [--out <file.json>]
 *                                      [--ignore words,block,placedBy,lastLine]
 *
 * The engine (packages/core and packages/rules-default) is loaded from `--root`, by default this
 * repository, so the same script measures any checkout; the corpus files and their expected vendors come
 * from this repository's scripts/corpus/corpus.json. Every file of a set whose vendor is a platform id is
 * parsed with that vendor, as run.ts does, and every rule defined in rules-default that applies to it is
 * run. Writes one JSON line per file, sorted by key: the vendor, the input format, the parser warnings
 * (code and line numbers), the sha256 of the tree, and every result in engine order (rule id, passed,
 * level, location, node id, message). With `--respace` each file is respaced first (respace.ts).
 * A parse that throws is written with the tree hash `crashed:<error name>` and no result; the summary
 * line counts these files, and diff-results.ts never reads a crashed file as identical.
 * Compare two outputs with diff-results.ts. Prints counts only, never configuration text.
 *
 * `--cross-vendor` parses every seventh corpus file (in key order) under the schema of every other vendor
 * and writes one line per parse, keyed `<file key> as <vendor>`, with its tree hash, warnings and input
 * format and no rule results; compare two such outputs with `diff-results.ts --fields tree`.
 *
 * `--files <dir>` parses every `<dir>/<vendor id>/<file>` with its directory's vendor and writes
 * `{ "<vendor id>/<file>": "<tree hash>" }` as JSON, sorted by key, to `--out` or to standard output.
 *
 * `--ignore <fields>` (a comma list of `words`, `block`, `placedBy` and `lastLine`) also records each tree's hash with
 * those fields of every node left out, keyed by the list as given (`treeHashIgnoring.words`,
 * `treeHashIgnoring.block`), to compare trees with an engine whose nodes do not have them
 * (`diff-results.ts --ignore <fields>`, with the same list, reads them); with `--files` it writes those hashes
 * instead.
 *
 * `--via scan` takes each file's results from the engine's `scan()` (vendor given, suppressions off,
 * one engine and one rule list per vendor for the whole run) instead of a new `RuleEngine` per file
 * (`--via engine`, the default), to show that both give the same results.
 */

import { createHash } from 'crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { Glob } from 'bun';
import type { ConfigNode, IRule, SecretLineContext } from '@sentriflow/core';
import * as contextsModule from '../../packages/core/src/engine/secrets/contexts';
import * as projectModule from '../../packages/core/src/engine/secrets/project';
import * as resultsModule from '../../packages/core/src/engine/secrets/results';
import * as spansModule from '../../packages/core/src/engine/secrets/spans';
import * as tokensModule from '../../packages/core/src/engine/secrets/tokens';
import { parseManifest, sourceFiles, sourceRoot, type CorpusManifest } from './manifest';
import { isRespaceMode, respace as respaceText, type RespaceMode } from './respace';

export const REPO_ROOT = join(import.meta.dir, '..', '..');

/** The engine's public module, its secret masker and its rules, as loaded from one checkout. */
export type CoreModule = typeof import('../../packages/core/src/index');
type MaskModules = [
  typeof import('../../packages/core/src/engine/secrets/tokens'),
  typeof import('../../packages/core/src/engine/secrets/spans'),
  typeof import('../../packages/core/src/engine/secrets/contexts'),
  typeof import('../../packages/core/src/engine/secrets/project'),
  typeof import('../../packages/core/src/engine/secrets/results'),
];
type Intersect<T extends readonly unknown[]> = T extends readonly [infer A, ...infer R] ? A & Intersect<R> : unknown;
/** The masking functions of one checkout, as one module: the per-role modules of the current layout, or the single module of an older one. */
export type SecretMaskModule = Intersect<MaskModules>;
type RulesModule = typeof import('../../packages/rules-default/src/index');

export interface Engine {
  root: string;
  core: CoreModule;
  secretMask: SecretMaskModule;
  /**
   * The secret context of every source line of a parsed file (split at `\n`), by its 0-based line number, as
   * the checkout's secret index reads it (`SecretIndex.lineContext`): `{}` for a line no node starts on.
   * Throws `FullResultsError` for a checkout without a secret index.
   */
  lineContexts: (ast: readonly ConfigNode[], text: string, vendor: string) => ReadonlyMap<number, SecretLineContext>;
  /** Vendor id -> every rule defined in rules-default that applies to it, as scripts/corpus/rules.ts builds it. */
  rulesByVendor: Map<string, IRule[]>;
}

export class FullResultsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FullResultsError';
  }
}

const isRule = (v: unknown): v is IRule =>
  typeof v === 'object' &&
  v !== null &&
  typeof (v as { id?: unknown }).id === 'string' &&
  typeof (v as { check?: unknown }).check === 'function';

const engines = new Map<string, Promise<Engine>>();

/**
 * Loads the engine of the checkout at `root` by dynamic import: its core, its secret masker, its line
 * contexts (`lineContextsOf`), and the rule set of every vendor, built as scripts/corpus/rules.ts builds it
 * (every rule defined under rules-default/src, shipped or not; NX-OS also runs the IOS rules). Loaded once
 * per root.
 */
export function loadEngine(root: string = REPO_ROOT): Promise<Engine> {
  const at = resolve(root);
  let engine = engines.get(at);
  if (!engine) {
    engine = importEngine(at);
    engines.set(at, engine);
  }
  return engine;
}

/** The masking functions of the checkout at `root`: from `engine/secretMask.ts` when it has one, else from `engine/secrets/`. */
async function importSecretMask(root: string): Promise<SecretMaskModule> {
  const engineDir = join(root, 'packages', 'core', 'src', 'engine');
  const single = join(engineDir, 'secretMask.ts');
  if (existsSync(single)) return (await import(single)) as SecretMaskModule;
  const parts = await Promise.all(
    ['tokens', 'spans', 'contexts', 'project', 'results'].map((name) => import(join(engineDir, 'secrets', `${name}.ts`)) as Promise<object>)
  );
  return Object.assign({}, ...parts) as SecretMaskModule;
}

/** The masking functions of this checkout. */
export const currentSecretMask: SecretMaskModule = Object.assign(
  {},
  tokensModule,
  spansModule,
  contextsModule,
  projectModule,
  resultsModule
) as SecretMaskModule;

/**
 * Whether the secret index gave a line a context: every line a node starts on has one (`nested` at least);
 * a line no node starts on reads `{}`.
 */
export const hasLineContext = (context: SecretLineContext): boolean => Object.keys(context).length > 0;

/** The deactivated statements of each tree `parseFile` returned, for a checkout whose parser keeps them (`getInactive`). */
const inactiveOf = new WeakMap<readonly ConfigNode[], readonly ConfigNode[]>();

/**
 * The line contexts of the checkout whose core is `core` (`Engine.lineContexts`): each file is made a
 * document as a scan makes it (its tree, text, vendor, the layout `detectInputFormat` chooses and, for a tree
 * `parseFile` returned, the deactivated statements its parser kept), and every
 * source line is read from that document's secret index. A checkout without `SecretIndex` has no index to
 * read, so asking it for line contexts throws `FullResultsError`.
 */
export function lineContextsOf(core: CoreModule, root: string): Engine['lineContexts'] {
  const loaded: Partial<Pick<CoreModule, 'SecretIndex' | 'ConfigDocument' | 'detectInputFormat'>> = core;
  const { SecretIndex, ConfigDocument, detectInputFormat } = loaded;
  if (SecretIndex === undefined || ConfigDocument === undefined || detectInputFormat === undefined) {
    return () => {
      throw new FullResultsError(`${root} has no secret index (SecretIndex); its line contexts cannot be read`);
    };
  }
  return (ast, text, vendor) => {
    const schema = core.getVendor(vendor);
    const doc = ConfigDocument.from({ roots: [...ast], text, vendor: schema, inputFormat: detectInputFormat(schema, text), inactive: inactiveOf.get(ast) });
    const index = SecretIndex.of(doc);
    const out = new Map<number, SecretLineContext>();
    const count = text.split('\n').length;
    for (let i = 0; i < count; i++) out.set(doc.startLine + i, index.lineContext(doc.startLine + i));
    return out;
  };
}

async function importEngine(root: string): Promise<Engine> {
  const coreIndex = join(root, 'packages', 'core', 'src', 'index.ts');
  const rulesIndex = join(root, 'packages', 'rules-default', 'src', 'index.ts');
  if (!existsSync(coreIndex) || !existsSync(rulesIndex)) {
    throw new FullResultsError(`${root} is not an engine checkout (packages/core and packages/rules-default)`);
  }
  const core = (await import(coreIndex)) as CoreModule;
  const secretMask = await importSecretMask(root);
  const rules = (await import(rulesIndex)) as RulesModule;

  const srcDir = join(root, 'packages', 'rules-default', 'src');
  const byId = new Map<string, IRule>();
  for (const r of rules.allRules) byId.set(r.id, r);
  const files = [...new Glob('**/*.ts').scanSync(srcDir)].sort();
  for (const file of files) {
    const mod = (await import(join(srcDir, file))) as Record<string, unknown>;
    for (const value of Object.values(mod)) {
      const items = Array.isArray(value) ? (value as unknown[]) : [value];
      for (const item of items) if (isRule(item) && !byId.has(item.id)) byId.set(item.id, item);
    }
  }
  const shipped = new Set(rules.allRules.map((r) => r.id));
  const unshipped = [...byId.values()].filter((r) => !shipped.has(r.id));
  const rulesByVendor = new Map<string, IRule[]>();
  for (const vendor of core.getAvailableVendors()) {
    const list = [...rules.getRulesByVendor(vendor)];
    const ids = new Set(list.map((r) => r.id));
    for (const r of unshipped) {
      const applies =
        core.ruleAppliesToVendor(r, vendor) || (vendor === 'cisco-nxos' && core.ruleAppliesToVendor(r, 'cisco-ios'));
      if (applies && !ids.has(r.id)) {
        list.push(r);
        ids.add(r.id);
      }
    }
    rulesByVendor.set(vendor, list);
  }
  return { root, core, secretMask, lineContexts: lineContextsOf(core, root), rulesByVendor };
}

// ---------------------------------------------------------------------------
// The corpus

/** One corpus file of a set whose vendor is a platform id. */
export interface CorpusFile {
  /** `<source id>:<set name>:<path>`; unique, and the sort order of every output. */
  key: string;
  source: string;
  vendor: string;
  text: string;
}

export interface CorpusFileOptions {
  /** Restrict to these source ids. */
  only?: ReadonlySet<string>;
  manifest?: string;
}

/**
 * Every corpus file whose set names a platform (not `unsupported`), sorted by key. A git source is read
 * from its checkout under `cache` and skipped when it is not there; a `path` source is read from this
 * repository. Empty and binary files are skipped, as in run.ts.
 */
export function corpusFiles(cache: string, options: CorpusFileOptions = {}): CorpusFile[] {
  const manifest: CorpusManifest = parseManifest(
    JSON.parse(readFileSync(options.manifest ?? join(import.meta.dir, 'corpus.json'), 'utf8'))
  );
  const out: CorpusFile[] = [];
  for (const source of manifest.sources) {
    if (options.only && !options.only.has(source.id)) continue;
    const root = sourceRoot(source, resolve(cache), REPO_ROOT);
    if (!existsSync(root)) continue;
    for (const set of source.sets) {
      if (set.vendor === 'unsupported') continue;
      for (const rel of sourceFiles(source, root, set)) {
        const full = join(root, rel);
        if (statSync(full).size === 0) continue;
        const buf = readFileSync(full);
        if (buf.includes(0)) continue;
        out.push({ key: `${source.id}:${set.name}:${rel}`, source: source.id, vendor: set.vendor, text: buf.toString('utf8') });
      }
    }
  }
  return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/**
 * The files of `dir`/<vendor id>/, by default packages/core/test/fixtures of this repository, each with
 * that directory's vendor and keyed `fixtures:<vendor id>/<file>`.
 */
export function fixtureFiles(
  isVendor: (id: string) => boolean,
  dir: string = join(REPO_ROOT, 'packages', 'core', 'test', 'fixtures')
): CorpusFile[] {
  const out: CorpusFile[] = [];
  for (const rel of [...new Glob('*/*').scanSync({ cwd: dir, onlyFiles: true })].sort()) {
    const vendor = rel.split('/')[0] ?? '';
    if (!isVendor(vendor)) continue;
    out.push({ key: `fixtures:${rel}`, source: 'fixtures', vendor, text: readFileSync(join(dir, rel), 'utf8') });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Results

export interface FileResults {
  key: string;
  vendor: string;
  inputFormat: string;
  treeHash: string;
  /** With --ignore <fields>: the tree hash with those node fields left out, keyed by the list as given. */
  treeHashIgnoring?: Record<string, string>;
  warnings: string[];
  results: Array<{
    ruleId: string;
    passed: boolean;
    level: string;
    loc: { startLine: number; endLine: number } | null;
    nodeId: string;
    message: string;
  }>;
}

/** A parse of one file: its tree, input format and warnings, or what it threw. */
export interface Parsed {
  ast: ConfigNode[];
  inputFormat: string;
  warnings: Array<{ code: string; lines: number[] }>;
  /** `<error name>` when parse() threw; the tree is then empty. */
  crashed: string | null;
}

export function parseFile(engine: Engine, vendor: string, text: string): Parsed {
  const parser = new engine.core.SchemaAwareParser({ vendor: engine.core.getVendor(vendor) });
  try {
    const ast = parser.parse(text);
    const kept: Partial<Pick<typeof parser, 'getInactive'>> = parser;
    const inactive = kept.getInactive?.();
    if (inactive) inactiveOf.set(ast, inactive);
    const warnings = parser.getWarnings().map((w) => ({ code: w.code, lines: [...w.lines] }));
    return { ast, inputFormat: parser.getInputFormat() ?? '', warnings, crashed: null };
  } catch (err) {
    return { ast: [], inputFormat: '', warnings: [], crashed: err instanceof Error ? err.name : 'thrown' };
  }
}

/** The node fields a tree hash can leave out (--ignore). */
export const IGNORABLE_FIELDS: readonly string[] = ['words', 'block', 'placedBy', 'lastLine'];

/** Node fields a tree hash leaves out: a comma list of `IGNORABLE_FIELDS` (`words`, `block,placedBy`). */
export type IgnoredField = string;

/** Whether `list` is a comma list of node fields a tree hash can leave out. */
export const isIgnoreList = (list: string): boolean => list.split(',').every((field) => IGNORABLE_FIELDS.includes(field));

/** The sha256 of a parse's tree, or `crashed:<error name>`; `ignore`: the node fields left out, a comma list. */
export const treeHashOf = (parsed: Parsed, ignore?: IgnoredField): string => {
  if (parsed.crashed) return `crashed:${parsed.crashed}`;
  const left = new Set(ignore?.split(','));
  return createHash('sha256')
    .update(JSON.stringify(parsed.ast, ignore ? (key, value: unknown) => (left.has(key) ? undefined : value) : undefined))
    .digest('hex');
};

/** How a run takes its results: a new RuleEngine per file, or the engine's scan() (--via). */
export type ResultsVia = 'engine' | 'scan';

/** One engine and one per-vendor rule source per loaded engine, for --via scan. */
const scanners = new WeakMap<Engine, { engine: InstanceType<CoreModule['RuleEngine']>; rules: { forVendor(vendor: string): readonly IRule[] } }>();

function resultsByScan(engine: Engine, vendor: string, text: string) {
  if (typeof engine.core.scan !== 'function') {
    throw new FullResultsError(`${engine.root} has no scan(); run it with --via engine`);
  }
  let scanner = scanners.get(engine);
  if (!scanner) {
    scanner = { engine: new engine.core.RuleEngine(), rules: { forVendor: (v) => engine.rulesByVendor.get(v) ?? [] } };
    scanners.set(engine, scanner);
  }
  return engine.core.scan(text, {
    vendor: engine.core.getVendor(vendor),
    rules: scanner.rules,
    engine: scanner.engine,
    suppressions: false,
  }).results;
}

/**
 * The full results of one text, parsed as `vendor` (respaced first when `mode` is given); with `rules`
 * false the tree only, and no result. `via`: where the results come from (see the header).
 */
export function fileResults(
  engine: Engine,
  key: string,
  vendor: string,
  text: string,
  mode?: RespaceMode,
  rules = true,
  ignore?: IgnoredField,
  via: ResultsVia = 'engine'
): FileResults {
  const input = mode ? respaceText(text, mode) : text;
  const parsed = parseFile(engine, vendor, input);
  const treeHash = treeHashOf(parsed);
  const warnings = parsed.warnings.map((w) => `${w.code} ${w.lines.join(',')}`);
  const results: FileResults['results'] = [];
  if (rules && !parsed.crashed) {
    const run =
      via === 'scan'
        ? resultsByScan(engine, vendor, input)
        : new engine.core.RuleEngine().run(parsed.ast, engine.rulesByVendor.get(vendor) ?? []);
    for (const r of run) {
      results.push({
        ruleId: r.ruleId,
        passed: r.passed,
        level: r.level,
        loc: r.loc ? { startLine: r.loc.startLine, endLine: r.loc.endLine } : null,
        nodeId: r.nodeId,
        message: r.message,
      });
    }
  }
  const out: FileResults = { key, vendor, inputFormat: parsed.inputFormat, treeHash, warnings, results };
  if (ignore) out.treeHashIgnoring = { [ignore]: treeHashOf(parsed, ignore) };
  return out;
}

export interface FullResultsOptions {
  /** Restrict to these source ids. */
  only?: ReadonlySet<string>;
  /** Every seventh file under every other vendor's schema, trees only (see the header). */
  crossVendor?: boolean;
  /** Also record the tree hash with this node field left out (treeHashIgnoring). */
  ignore?: IgnoredField;
  /** Where the results come from (--via); default 'engine'. */
  via?: ResultsVia;
}

/** How often --cross-vendor samples the corpus: every CROSS_VENDOR_STEP-th file in key order. */
export const CROSS_VENDOR_STEP = 7;

/**
 * Every CROSS_VENDOR_STEP-th of `files`, in the order given, parsed under the schema of every other vendor,
 * keyed `<file key> as <vendor>`: trees only, no rule results (--cross-vendor).
 */
export function crossVendorResults(
  engine: Engine,
  files: readonly CorpusFile[],
  respace?: RespaceMode,
  ignore?: IgnoredField
): FileResults[] {
  const vendors = engine.core.getAvailableVendors();
  const out: FileResults[] = [];
  files.forEach((file, i) => {
    if (i % CROSS_VENDOR_STEP !== 0) return;
    for (const vendor of vendors) {
      if (vendor !== file.vendor) out.push(fileResults(engine, `${file.key} as ${vendor}`, vendor, file.text, respace, false, ignore));
    }
  });
  return out;
}

/** The full results of every corpus file (corpusFiles), sorted by key, with the engine at `root`. */
export async function fullResults(
  root: string,
  cache: string,
  respace?: RespaceMode,
  options: FullResultsOptions = {}
): Promise<FileResults[]> {
  const engine = await loadEngine(root);
  const files = corpusFiles(cache, options.only ? { only: options.only } : {});
  if (!options.crossVendor) {
    return files.map((file) =>
      fileResults(engine, file.key, file.vendor, file.text, respace, true, options.ignore, options.via)
    );
  }
  return crossVendorResults(engine, files, respace, options.ignore);
}

/** Whether a tree hash (treeHashOf) records a parse that threw. */
export const isCrashHash = (treeHash: string): boolean => treeHash.startsWith('crashed:');

/** The summary line of a run: files, results and the files whose parse threw. */
export function fullResultsSummary(files: readonly FileResults[], out: string): string {
  const results = files.reduce((n, f) => n + f.results.length, 0);
  const crashed = files.filter((f) => isCrashHash(f.treeHash)).length;
  return `${files.length} files, ${results} results, ${crashed} crashed -> ${out}`;
}

/**
 * `{ "<vendor id>/<file>": "<tree hash>" }` of every file of `dir`/<vendor id>/ (fixtureFiles), sorted by key;
 * `ignore`: a node field left out of the hashes.
 */
export async function treeHashes(root: string, dir: string, ignore?: IgnoredField): Promise<Record<string, string>> {
  const engine = await loadEngine(root);
  const vendors = new Set(engine.core.getAvailableVendors());
  const out: Record<string, string> = {};
  for (const file of fixtureFiles((id) => vendors.has(id), resolve(dir))) {
    out[file.key.slice('fixtures:'.length)] = treeHashOf(parseFile(engine, file.vendor, file.text), ignore);
  }
  return out;
}

/** One JSON line per file. */
export const toJsonl = (files: readonly FileResults[]): string => files.map((f) => `${JSON.stringify(f)}\n`).join('');

export const fromJsonl = (text: string): FileResults[] =>
  text
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as FileResults);

// ---------------------------------------------------------------------------
// Command line

export interface FullResultsArgs {
  root: string;
  cache: string;
  out: string;
  respace?: RespaceMode;
  only?: Set<string>;
  crossVendor?: boolean;
  /** --files <dir>: tree hashes of the files of <dir>/<vendor id>/ instead of the corpus. */
  files?: string;
  /** --ignore <fields>: also hash each tree without those node fields (with --files, instead). */
  ignore?: IgnoredField;
  /** --via engine|scan: where the results come from. */
  via?: ResultsVia;
}

export function parseFullResultsArgs(argv: string[]): FullResultsArgs {
  const args: FullResultsArgs = { root: REPO_ROOT, cache: '.corpus-cache', out: '' };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag === '--cross-vendor') {
      args.crossVendor = true;
      continue;
    }
    if (
      flag !== '--root' &&
      flag !== '--cache' &&
      flag !== '--out' &&
      flag !== '--respace' &&
      flag !== '--only' &&
      flag !== '--files' &&
      flag !== '--ignore' &&
      flag !== '--via'
    ) {
      throw new FullResultsError(`unknown option: ${flag ?? ''}`);
    }
    if (value === undefined) throw new FullResultsError(`${flag} needs a value`);
    i++;
    if (flag === '--root') args.root = value;
    else if (flag === '--files') args.files = value;
    else if (flag === '--ignore') {
      if (!isIgnoreList(value)) throw new FullResultsError(`--ignore takes a comma list of ${IGNORABLE_FIELDS.join(', ')}`);
      args.ignore = value;
    }
    else if (flag === '--via') {
      if (value !== 'engine' && value !== 'scan') throw new FullResultsError('--via takes engine or scan');
      args.via = value;
    }
    else if (flag === '--cache') args.cache = value;
    else if (flag === '--out') args.out = value;
    else if (flag === '--only') args.only = new Set(value.split(',').filter(Boolean));
    else if (isRespaceMode(value)) args.respace = value;
    else throw new FullResultsError(`--respace must be double, tab or mixed`);
  }
  if (args.files !== undefined && (args.crossVendor || args.respace || args.only || args.via)) {
    throw new FullResultsError('--files takes only --root, --out and --ignore');
  }
  if (args.out === '' && args.files === undefined) throw new FullResultsError('--out <file.jsonl> is required');
  return args;
}

async function main(): Promise<void> {
  const args = parseFullResultsArgs(process.argv.slice(2));
  if (args.files !== undefined) {
    const hashes = await treeHashes(args.root, args.files, args.ignore);
    const json = `${JSON.stringify(hashes, null, 2)}\n`;
    const crashed = Object.values(hashes).filter(isCrashHash).length;
    if (args.out === '') process.stdout.write(json);
    else {
      writeFileSync(resolve(args.out), json);
      console.log(`${Object.keys(hashes).length} files, ${crashed} crashed -> ${resolve(args.out)}`);
    }
    if (args.out === '' && crashed > 0) console.error(`${crashed} crashed`);
    if (Object.keys(hashes).length === 0) {
      console.error(`no file under ${args.files}/<vendor id>/ was read`);
      process.exitCode = 1;
    }
    return;
  }
  const options: FullResultsOptions = {};
  if (args.only) options.only = args.only;
  if (args.crossVendor) options.crossVendor = true;
  if (args.ignore) options.ignore = args.ignore;
  if (args.via) options.via = args.via;
  const files = await fullResults(args.root, args.cache, args.respace, options);
  writeFileSync(resolve(args.out), toJsonl(files));
  console.log(fullResultsSummary(files, resolve(args.out)));
  if (files.length === 0) {
    console.error('no corpus files were read: run scripts/corpus/fetch.ts first');
    process.exitCode = 1;
  }
}

if (import.meta.main) await main();
