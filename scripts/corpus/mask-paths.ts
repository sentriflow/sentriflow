#!/usr/bin/env bun
/**
 * Every masking path as a differential between two engines, and planted secrets on every path of one.
 *
 *   bun scripts/corpus/mask-paths.ts --base <checkout> [--head <checkout>] --cache <dir> [--paths T,W,...] [--json <file>]
 *   bun scripts/corpus/mask-paths.ts --base <checkout> [--head <checkout>] --files <dir> [--generated <n>] [--seed <n>] [--paths ...]
 *   bun scripts/corpus/mask-paths.ts [--root <checkout>] --planted <n> [--seed <n>] [--paths ...] [--json <file>]
 *
 * The paths, each one way a secret leaves the engine:
 *   T   `maskSecretText` of each line a node starts on, in the context the engine's tree gives it (as mask-diff.ts)
 *   W   `maskSecretWords` of the same lines
 *   S   the same lines with the spans of `secretSpans` masked
 *   O   the same lines masked from `secretValueOffset` to their end
 *   M   the message of every result of `scan()` (every rule that applies to the vendor, and three probe rules
 *       that echo a node's id and words, its last word, and its children's ids)
 *   N   the node id of every result
 *   Z0  `sanitizeConfig` with `keepText` false, line by line; Z1 the same with `keepText` true
 *   F   the SARIF fingerprint input of every failed result: the CLI's exported `fingerprintInput` when it
 *       has one, else the 0.18.0 rule (the line's words masked, then the SNMP retry against the node id);
 *       for planted secrets, also the SARIF document of `buildMultiFileSarif`
 *   P   the playground: each checkout's bundles built with its scripts/browser-bundle.ts and run in an
 *       empty `vm` context; the `scanConfig` messages and the `sanitizeForShare` text (both modes)
 *
 * Differential (`--base`, `--head`): the corpus (`--cache`) or the files of `--files <dir>/<vendor id>/`,
 * plus `--generated <n>` planted cases (mask-cases.ts) from `--seed`. Results pair by rule id, start
 * line and occurrence; sanitised lines and masked lines pair by line. Each pair is classified as in
 * mask-diff.ts (`classify`): MASKS-LESS when head shows some piece more often than base. A sanitised
 * line shows the pieces of the input line it still holds (placeholders are not input). Prints one line
 * per difference (key, 1-based line, path, class) and one count line per path; exits 1 on MASKS-LESS.
 * P runs on `--files` only.
 *
 * Planted (`--planted <n>`): the engine at `--root` runs every path over `n` planted cases. A reveal is a
 * planted secret, or any nine-character run of it, in a path's output; reveals in a family and path that
 * scripts/corpus/mask-exceptions.json lists are excepted. An exception that no reveal matched is stale.
 * The default communities of a case must stay shown on W, S, M, N, Z0, Z1 and F, where 0.18.0 shows
 * them. Exits 1 on an unexcepted reveal, a stale exception or a hidden default.
 *
 * Prints keys, families, vendors, paths, counts and line numbers only; never configuration text or a
 * planted value.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import vm from 'vm';
import type { ConfigNode, IRule, RuleResult } from '@sentriflow/core';
import { REPO_ROOT, corpusFiles, fixtureFiles, loadEngine, parseFile, type CorpusFile, type Engine } from './full-results';
import { textLines, PIECE_SEPARATORS } from './invariants';
import { classify, type MaskClass, type MaskDifference } from './mask-diff';
import { MASK_FAMILIES, hasWord, plantedCases, type MaskFamily, type PlantedCase } from './mask-cases';

export type MaskPath = 'T' | 'W' | 'S' | 'O' | 'M' | 'N' | 'Z0' | 'Z1' | 'F' | 'P';
export const MASK_PATHS: readonly MaskPath[] = ['T', 'W', 'S', 'O', 'M', 'N', 'Z0', 'Z1', 'F', 'P'];
/** The paths a corpus run takes: P needs the files in hand. */
export const CORPUS_PATHS: readonly MaskPath[] = ['T', 'W', 'S', 'O', 'M', 'N', 'Z0', 'Z1', 'F'];
/** The paths where 0.18.0 shows a default community (T masks from the value to the end of the line, O likewise). */
export const DEFAULT_PATHS: ReadonlySet<MaskPath> = new Set<MaskPath>(['W', 'S', 'M', 'N', 'Z0', 'Z1', 'F']);

export interface PathCount {
  items: number;
  equal: number;
  masksMore: number;
  masksLess: number;
  unpaired: number;
}

/** A difference on one path (`line` 1-based; for a result, its start line). */
export interface PathDifference extends Omit<MaskDifference, 'output' | 'kind'> {
  output: MaskPath;
  kind: MaskClass | 'unpaired';
}

export interface MaskException {
  family: MaskFamily;
  paths: MaskPath[];
  register: string;
  closedBy: string;
}

export class MaskPathsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MaskPathsError';
  }
}

// ---------------------------------------------------------------------------
// Engines

type SarifModule = typeof import('../../packages/cli/src/sarif');
type Scan = (content: string, vendorId?: string) => { findings?: Array<{ ruleId: string; message: string; loc?: { startLine: number } }> };
type Share = (content: string, vendorId?: string, keepText?: boolean) => { text: string };

/** One checkout's engine with the CLI's SARIF module and, built on first use, its playground bundles. */
export interface PathEngine extends Engine {
  sarif: SarifModule;
  playground?: Promise<{ scanConfig: Scan; sanitizeForShare: Share }>;
}

const pathEngines = new Map<string, Promise<PathEngine>>();

/** The engine at `root` (loaded as full-results.ts loads it) and its CLI's SARIF module. */
export function loadPathEngine(root: string = REPO_ROOT): Promise<PathEngine> {
  const at = resolve(root);
  let engine = pathEngines.get(at);
  if (!engine) {
    engine = (async () => {
      const base = await loadEngine(at);
      const sarif = (await import(join(at, 'packages', 'cli', 'src', 'sarif.ts'))) as SarifModule;
      return { ...base, sarif };
    })();
    pathEngines.set(at, engine);
  }
  return engine;
}

/** Runs an ESM bundle in an empty context (no Node or DOM globals) and returns its exports, as tests/browser-bundle.test.ts does. */
const loadBundle = <T>(file: string): T => {
  const code = readFileSync(file, 'utf-8').replace(/export\s*\{([^}]*)\};?\s*$/, (_m, names: string) => {
    const pairs = names.split(',').map((s) => s.trim().split(/\s+as\s+/));
    return `globalThis.__bundle={${pairs.map(([a, b]) => `${b ?? a}:${a}`).join(',')}};`;
  });
  const context = vm.createContext({});
  vm.runInContext(code, context);
  return (context as { __bundle: T }).__bundle;
};

/** The playground of one checkout: its engine and sanitiser bundles, built with its own builder. */
function playgroundOf(engine: PathEngine): Promise<{ scanConfig: Scan; sanitizeForShare: Share }> {
  engine.playground ??= (async () => {
    const builder = (await import(join(engine.root, 'scripts', 'browser-bundle.ts'))) as {
      buildBrowserBundle: (outfile: string, options?: { entry?: string }) => Promise<unknown>;
    };
    const dir = mkdtempSync(join(tmpdir(), 'mask-paths-'));
    try {
      const main = join(dir, 'bundle.mjs');
      const share = join(dir, 'sanitize.mjs');
      await builder.buildBrowserBundle(main);
      await builder.buildBrowserBundle(share, { entry: join(engine.root, 'scripts', 'browser-sanitize-entry.ts') });
      const { scanConfig } = loadBundle<{ scanConfig: Scan }>(main);
      const { sanitizeForShare } = loadBundle<{ sanitizeForShare: Share }>(share);
      return { scanConfig, sanitizeForShare };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  })();
  return engine.playground;
}

// ---------------------------------------------------------------------------
// Probe rules: they echo what a rule may echo, so the result masker is tried on every node

const probe = (id: string, message: (node: ConfigNode) => string | null): IRule => ({
  id,
  metadata: { level: 'warning', obu: 'mask-paths', owner: 'mask-paths' },
  check: (node) => {
    const text = message(node);
    return { passed: text === null, message: text ?? '', ruleId: id, nodeId: node.id, level: 'warning', loc: node.loc };
  },
});

export const PROBE_RULES: readonly IRule[] = [
  probe('MASK-PROBE-ID', (node) => `${node.id} [${node.params.join('|')}]`),
  probe('MASK-PROBE-LAST', (node) => node.params[node.params.length - 1] ?? null),
  probe('MASK-PROBE-CHILDREN', (node) => (node.children.length > 0 ? node.children.map((c) => c.id).join('; ') : null)),
];

// ---------------------------------------------------------------------------
// One engine's outputs on one file

/** A file to compare: its key, the vendor it is read as, its text. */
export type PathFile = Pick<CorpusFile, 'key' | 'vendor' | 'text'>;

interface LineOutputs {
  T: string;
  W: string;
  S: string;
  O: string;
}

interface FileOutputs {
  /** Per 0-based line a node starts on. */
  lines: Map<number, LineOutputs>;
  results: RuleResult[];
  /** Per sanitiser mode, the output lines (or the thrown error's name). */
  Z0: string[];
  Z1: string[];
  /** Fingerprint input per result index (failed, not absent, on a line with text). */
  F: Map<number, string>;
}

const spansMasked = (line: string, spans: ReadonlyArray<{ start: number; end: number }>, mask: string): string => {
  let out = '';
  let at = 0;
  for (const span of spans) {
    out += line.slice(at, span.start) + mask;
    at = span.end;
  }
  return out + line.slice(at);
};

const lineOutputs = (engine: Engine, line: string, context: { snmp?: boolean; nested?: boolean }): LineOutputs => {
  const m = engine.secretMask;
  const offset = m.secretValueOffset(line, context);
  return {
    T: m.maskSecretText(line, context),
    W: m.maskSecretWords(line, context),
    S: spansMasked(line, m.secretSpans(line, context), m.SECRET_MASK),
    O: offset < 0 ? line : line.slice(0, offset) + m.SECRET_MASK,
  };
};

const normalise = (text: string): string => text.trim().replace(/\s+/g, ' ');

/** The 0.18.0 fingerprint input of a reported line: its words masked, then the SNMP retry against the node id. */
const relFingerprint = (engine: Engine, lineText: string, nodeId: string): string => {
  const { maskSecretWords, SECRET_MASK } = engine.secretMask;
  const line = normalise(maskSecretWords(lineText));
  const at = nodeId.indexOf(SECRET_MASK);
  if (at < 0 || line.includes(SECRET_MASK)) return line;
  const shown = normalise(nodeId.slice(0, at));
  if (shown === '' || !line.startsWith(shown)) return line;
  const snmp = normalise(maskSecretWords(lineText, { snmp: true }));
  return snmp.includes(SECRET_MASK) ? snmp : `${shown} ${SECRET_MASK}`;
};

type FingerprintInput = (maskedLine: string | undefined, result: RuleResult) => string | undefined;

/** The fingerprint input of one result as the engine's CLI builds it; undefined when it builds none. */
const fingerprintOf = (engine: PathEngine, sourceLines: readonly string[], result: RuleResult): string | undefined => {
  if (result.passed || result.absent || !result.loc) return undefined;
  const lineText = sourceLines[result.loc.startLine];
  if (lineText === undefined || lineText.trim() === '') return undefined;
  const own = (engine.sarif as unknown as { fingerprintInput?: FingerprintInput }).fingerprintInput;
  if (typeof own === 'function') return own(relFingerprint(engine, lineText, result.nodeId), result);
  return relFingerprint(engine, lineText, result.nodeId);
};

const sanitised = (engine: Engine, file: PathFile, keepText: boolean): string[] => {
  try {
    return textLines(engine.core.sanitizeConfig(file.text, { vendorId: file.vendor, keepText }).text);
  } catch (error) {
    return [`<${error instanceof Error ? error.name : 'thrown'}>`];
  }
};

function fileOutputs(engine: PathEngine, file: PathFile, paths: ReadonlySet<MaskPath>, probes: readonly IRule[] = PROBE_RULES): FileOutputs {
  const parsed = parseFile(engine, file.vendor, file.text);
  const out: FileOutputs = { lines: new Map(), results: [], Z0: [], Z1: [], F: new Map() };
  if (paths.has('T') || paths.has('W') || paths.has('S') || paths.has('O')) {
    const lines = textLines(file.text);
    const contexts = engine.secretMask.lineSecretContexts(parsed.ast);
    const nested = engine.secretMask.nestedSecretLines(parsed.ast);
    for (const [index, scope] of contexts) {
      const line = lines[index];
      if (line !== undefined) out.lines.set(index, lineOutputs(engine, line, { snmp: scope.snmp, nested: nested.has(index) }));
    }
  }
  if ((paths.has('M') || paths.has('N') || paths.has('F')) && !parsed.crashed) {
    // the product pipeline (scan, vendor given, suppressions off), as full-results.ts --via scan
    const rules = [...(engine.rulesByVendor.get(file.vendor) ?? []), ...probes];
    out.results = engine.core.scan(file.text, {
      vendor: engine.core.getVendor(file.vendor),
      rules: { forVendor: () => rules },
      engine: new engine.core.RuleEngine(),
      suppressions: false,
    }).results;
    if (paths.has('F')) {
      const sourceLines = file.text.split(/\r\n|\r|\n/);
      out.results.forEach((r, i) => {
        const input = fingerprintOf(engine, sourceLines, r);
        if (input !== undefined) out.F.set(i, input);
      });
    }
  }
  if (paths.has('Z0')) out.Z0 = sanitised(engine, file, false);
  if (paths.has('Z1')) out.Z1 = sanitised(engine, file, true);
  return out;
}

/** `<rule id>|<start line>|<occurrence>` of each result, in order. */
const resultKeys = (results: ReadonlyArray<{ ruleId: string; loc?: { startLine: number } | undefined }>): string[] => {
  const seen = new Map<string, number>();
  return results.map((r) => {
    const base = `${r.ruleId}|${r.loc?.startLine ?? -1}`;
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return `${base}|${n}`;
  });
};

// ---------------------------------------------------------------------------
// Comparing

/** Pieces of `text` that are pieces of `input` too: what a sanitised line still shows of its input. */
const inputPieces = (text: string, input: ReadonlySet<string>): string =>
  text
    .split(PIECE_SEPARATORS)
    .filter((p) => p !== '' && input.has(p))
    .join(' ');

const emptyCount = (): PathCount => ({ items: 0, equal: 0, masksMore: 0, masksLess: 0, unpaired: 0 });

class Tally {
  readonly counts = Object.fromEntries(MASK_PATHS.map((p) => [p, emptyCount()])) as Record<MaskPath, PathCount>;
  readonly differences: PathDifference[] = [];

  /** Compares one pair; `mask` is the engine's mask (masked forms) or null (sanitised forms, read against `input`). */
  pair(key: string, line: number, path: MaskPath, base: string, head: string, mask: string, input?: ReadonlySet<string>): void {
    const count = this.counts[path];
    count.items++;
    if (base === head) {
      count.equal++;
      return;
    }
    const kind = input ? classify(inputPieces(base, input), inputPieces(head, input), mask) : classify(base, head, mask);
    if (kind === 'equal') count.equal++;
    else if (kind === 'masks-more') count.masksMore++;
    else count.masksLess++;
    if (kind !== 'equal' || !input) this.differences.push({ key, line, output: path, kind });
  }

  unpaired(key: string, line: number, path: MaskPath): void {
    this.counts[path].items++;
    this.counts[path].unpaired++;
    this.differences.push({ key, line, output: path, kind: 'unpaired' });
  }
}

/** Pairs results by key and compares one field of each pair. */
const compareKeyed = (
  tally: Tally,
  key: string,
  path: MaskPath,
  base: ReadonlyArray<{ k: string; line: number; text: string }>,
  head: ReadonlyArray<{ k: string; line: number; text: string }>,
  mask: string
): void => {
  const heads = new Map(head.map((h) => [h.k, h]));
  for (const b of base) {
    const h = heads.get(b.k);
    if (!h) tally.unpaired(key, b.line + 1, path);
    else {
      tally.pair(key, b.line + 1, path, b.text, h.text, mask);
      heads.delete(b.k);
    }
  }
  for (const h of heads.values()) tally.unpaired(key, h.line + 1, path);
};

const compareLines = (tally: Tally, file: PathFile, path: MaskPath, base: readonly string[], head: readonly string[], mask: string): void => {
  const input = textLines(file.text);
  const n = Math.max(base.length, head.length);
  for (let i = 0; i < n; i++) {
    const b = base[i];
    const h = head[i];
    if (b === undefined || h === undefined) tally.unpaired(file.key, i + 1, path);
    else tally.pair(file.key, i + 1, path, b, h, mask, new Set((input[i] ?? '').split(PIECE_SEPARATORS).filter((p) => p !== '')));
  }
};

function compareFile(tally: Tally, base: PathEngine, head: PathEngine, file: PathFile, paths: ReadonlySet<MaskPath>): void {
  const b = fileOutputs(base, file, paths);
  const h = fileOutputs(head, file, paths);
  const mask = head.secretMask.SECRET_MASK;
  const lines = textLines(file.text);
  for (const index of [...new Set([...b.lines.keys(), ...h.lines.keys()])].sort((x, y) => x - y)) {
    const line = lines[index];
    if (line === undefined) continue;
    // a line one engine gives no context: the maskers' own default, as mask-diff.ts
    const bo = b.lines.get(index) ?? lineOutputs(base, line, {});
    const ho = h.lines.get(index) ?? lineOutputs(head, line, {});
    for (const path of ['T', 'W', 'S', 'O'] as const) if (paths.has(path)) tally.pair(file.key, index + 1, path, bo[path], ho[path], mask);
  }
  const keyed = (out: FileOutputs, field: 'message' | 'nodeId') => {
    const keys = resultKeys(out.results);
    return out.results.map((r, i) => ({ k: keys[i] ?? '', line: r.loc?.startLine ?? -1, text: String(r[field]) }));
  };
  if (paths.has('M')) compareKeyed(tally, file.key, 'M', keyed(b, 'message'), keyed(h, 'message'), mask);
  if (paths.has('N')) compareKeyed(tally, file.key, 'N', keyed(b, 'nodeId'), keyed(h, 'nodeId'), mask);
  if (paths.has('F')) {
    const fingerprints = (out: FileOutputs) => {
      const keys = resultKeys(out.results);
      return [...out.F].map(([i, text]) => ({ k: keys[i] ?? '', line: out.results[i]?.loc?.startLine ?? -1, text }));
    };
    compareKeyed(tally, file.key, 'F', fingerprints(b), fingerprints(h), mask);
  }
  if (paths.has('Z0')) compareLines(tally, file, 'Z0', b.Z0, h.Z0, mask);
  if (paths.has('Z1')) compareLines(tally, file, 'Z1', b.Z1, h.Z1, mask);
}

async function comparePlayground(tally: Tally, base: PathEngine, head: PathEngine, file: PathFile): Promise<void> {
  const [pb, ph] = await Promise.all([playgroundOf(base), playgroundOf(head)]);
  const mask = head.secretMask.SECRET_MASK;
  const findings = (scan: Scan) => {
    let list: Array<{ ruleId: string; message: string; loc?: { startLine: number } }>;
    try {
      list = scan(file.text, file.vendor).findings ?? [];
    } catch {
      list = [];
    }
    const keys = resultKeys(list);
    return list.map((f, i) => ({ k: keys[i] ?? '', line: f.loc?.startLine ?? -1, text: f.message }));
  };
  compareKeyed(tally, file.key, 'P', findings(pb.scanConfig), findings(ph.scanConfig), mask);
  for (const keepText of [false, true]) {
    const text = (share: Share): string[] => {
      try {
        return textLines(share(file.text, file.vendor, keepText).text);
      } catch (error) {
        return [`<${error instanceof Error ? error.name : 'thrown'}>`];
      }
    };
    compareLines(tally, file, 'P', text(pb.sanitizeForShare), text(ph.sanitizeForShare), mask);
  }
}

/** The planted cases of `--generated` as files: keyed `generated:<index>:<family>`, read as their `parseAs`. */
export const generatedFiles = (count: number, seed: number): PathFile[] =>
  [...plantedCases(seed, count)].map((c, i) => ({ key: `generated:${i}:${c.family}`, vendor: c.parseAs, text: c.text }));

export type MaskPathsSource = { cache: string } | { files: string; generated?: { count: number; seed: number } };

/**
 * The differential of every requested path between the engines at `base` and `head` (checkout paths, or
 * engines already loaded, such as one whose maskers are replaced for a test).
 */
export async function maskPaths(
  base: string | PathEngine,
  head: string | PathEngine,
  source: MaskPathsSource,
  paths: readonly MaskPath[]
): Promise<{ counts: Record<MaskPath, PathCount>; differences: PathDifference[]; files: number }> {
  const b = typeof base === 'string' ? await loadPathEngine(base) : base;
  const h = typeof head === 'string' ? await loadPathEngine(head) : head;
  const wanted = new Set(paths);
  if ('cache' in source && wanted.has('P')) throw new MaskPathsError('P runs on --files and --generated input only');
  const files: PathFile[] =
    'cache' in source
      ? corpusFiles(source.cache)
      : [
          ...fixtureFiles((id) => h.core.isValidVendor(id), resolve(source.files)),
          ...(source.generated ? generatedFiles(source.generated.count, source.generated.seed) : []),
        ];
  const tally = new Tally();
  for (const file of files) {
    compareFile(tally, b, h, file, wanted);
    if (wanted.has('P')) await comparePlayground(tally, b, h, file);
  }
  return { counts: tally.counts, differences: tally.differences, files: files.length };
}

// ---------------------------------------------------------------------------
// Planted secrets

export const EXCEPTIONS_FILE = join(import.meta.dir, 'mask-exceptions.json');

const isFamily = (v: unknown): v is MaskFamily => typeof v === 'string' && (MASK_FAMILIES as readonly string[]).includes(v);
const isPath = (v: unknown): v is MaskPath => typeof v === 'string' && (MASK_PATHS as readonly string[]).includes(v);

export function parseExceptions(json: unknown): MaskException[] {
  if (!Array.isArray(json)) throw new MaskPathsError('mask-exceptions.json: not a list');
  return json.map((entry: unknown, i) => {
    const e = entry as Partial<Record<keyof MaskException, unknown>>;
    if (typeof entry !== 'object' || entry === null || !isFamily(e.family) || !Array.isArray(e.paths) || !e.paths.every(isPath)) {
      throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs a family and a list of paths`);
    }
    if (typeof e.register !== 'string' || typeof e.closedBy !== 'string') {
      throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs register and closedBy`);
    }
    return { family: e.family, paths: e.paths, register: e.register, closedBy: e.closedBy };
  });
}

export const loadExceptions = (file: string = EXCEPTIONS_FILE): MaskException[] => parseExceptions(JSON.parse(readFileSync(file, 'utf8')));

export interface Reveal {
  family: MaskFamily;
  path: MaskPath;
  vendor: string;
  /** The case's index in the run. */
  index: number;
}

export interface PlantedOutcome {
  /** Reveals outside the exceptions. */
  reveals: Reveal[];
  /** Reveals an exception covers. */
  excepted: Reveal[];
  /** `<family>:<path>` of every exception path that no reveal matched. */
  stale: string[];
  /** Default communities checked on the default paths, and how many of them were hidden. */
  defaults: number;
  defaultsHidden: number;
  documents: number;
  secrets: number;
}

/** The nine-character runs of a secret: any of them in an output is a reveal. */
const runsOf = (secret: string): string[] => {
  const out: string[] = [];
  for (let i = 0; i + 9 <= secret.length; i++) out.push(secret.slice(i, i + 9));
  return out.length > 0 ? out : [secret];
};

/** Every output of one engine on one planted case, per path. */
async function plantedOutputs(engine: PathEngine, c: PlantedCase, paths: ReadonlySet<MaskPath>): Promise<Map<MaskPath, string>> {
  const file: PathFile = { key: 'planted', vendor: c.parseAs, text: c.text };
  // the children probe shows every section's children (EA-10 d): it runs on that family's cases only
  const probes = c.family === 'section-lists-children' ? PROBE_RULES : PROBE_RULES.filter((r) => r.id !== 'MASK-PROBE-CHILDREN');
  const out = fileOutputs(engine, file, paths, probes);
  const joined = new Map<MaskPath, string>();
  for (const path of ['T', 'W', 'S', 'O'] as const) {
    if (paths.has(path)) joined.set(path, [...out.lines.values()].map((l) => l[path]).join('\n'));
  }
  if (paths.has('M')) joined.set('M', out.results.map((r) => `${r.message}\n${r.remediation ?? ''}`).join('\n'));
  if (paths.has('N')) joined.set('N', out.results.map((r) => r.nodeId).join('\n'));
  if (paths.has('Z0')) joined.set('Z0', out.Z0.join('\n'));
  if (paths.has('Z1')) joined.set('Z1', out.Z1.join('\n'));
  if (paths.has('F')) {
    const failed = out.results.filter((r) => !r.passed);
    const sarif = engine.sarif.buildMultiFileSarif([{ filePath: 'planted.cfg', results: failed, content: c.text }]);
    joined.set('F', `${[...out.F.values()].join('\n')}\n${JSON.stringify(sarif)}`);
  }
  if (paths.has('P')) {
    const pg = await playgroundOf(engine);
    let text = '';
    try {
      text += JSON.stringify(pg.scanConfig(c.text, c.parseAs));
    } catch (error) {
      text += error instanceof Error ? error.name : 'thrown';
    }
    for (const keepText of [false, true]) {
      try {
        text += `\n${pg.sanitizeForShare(c.text, c.parseAs, keepText).text}`;
      } catch (error) {
        text += `\n${error instanceof Error ? error.name : 'thrown'}`;
      }
    }
    joined.set('P', text);
  }
  return joined;
}

/**
 * Plants `cases` in the engine at `root` (a checkout path or a loaded engine) and looks for their secrets on
 * every requested path. `exceptions`: by default scripts/corpus/mask-exceptions.json.
 */
export async function plantedReveals(
  root: string | PathEngine,
  cases: Iterable<PlantedCase>,
  paths: readonly MaskPath[],
  exceptions: readonly MaskException[] = loadExceptions()
): Promise<PlantedOutcome> {
  const engine = typeof root === 'string' ? await loadPathEngine(root) : root;
  const wanted = new Set(paths);
  const outcome: PlantedOutcome = { reveals: [], excepted: [], stale: [], defaults: 0, defaultsHidden: 0, documents: 0, secrets: 0 };
  const matched = new Set<string>();
  let index = 0;
  for (const c of cases) {
    const outputs = await plantedOutputs(engine, c, wanted);
    const runs = c.secrets.flatMap(runsOf);
    for (const [path, text] of outputs) {
      if (runs.some((run) => text.includes(run))) {
        const reveal: Reveal = { family: c.family, path, vendor: c.vendor, index };
        const covered = exceptions.some((e) => e.family === c.family && e.paths.includes(path));
        if (covered) {
          outcome.excepted.push(reveal);
          matched.add(`${c.family}:${path}`);
        } else outcome.reveals.push(reveal);
      }
      if (DEFAULT_PATHS.has(path)) {
        for (const word of c.shown) {
          outcome.defaults++;
          if (!hasWord(text, word)) outcome.defaultsHidden++;
        }
      }
    }
    outcome.documents++;
    outcome.secrets += c.secrets.length;
    index++;
  }
  for (const e of exceptions) {
    for (const path of e.paths) if (wanted.has(path) && !matched.has(`${e.family}:${path}`)) outcome.stale.push(`${e.family}:${path}`);
  }
  return outcome;
}

// ---------------------------------------------------------------------------
// Command line

export interface MaskPathsArgs {
  base?: string;
  head: string;
  root: string;
  cache?: string;
  files?: string;
  generated?: number;
  seed: number;
  paths?: MaskPath[];
  planted?: number;
  json?: string;
}

const count = (flag: string, value: string): number => {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new MaskPathsError(`${flag} takes a whole number`);
  return n;
};

export function parseMaskPathsArgs(argv: string[]): MaskPathsArgs {
  const args: MaskPathsArgs = { head: REPO_ROOT, root: REPO_ROOT, seed: 19 };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i] ?? '';
    const value = argv[i + 1];
    if (value === undefined) throw new MaskPathsError(`${flag} needs a value`);
    if (flag === '--base') args.base = resolve(value);
    else if (flag === '--head') args.head = resolve(value);
    else if (flag === '--root') args.root = resolve(value);
    else if (flag === '--cache') args.cache = value;
    else if (flag === '--files') args.files = value;
    else if (flag === '--generated') args.generated = count(flag, value);
    else if (flag === '--seed') args.seed = count(flag, value);
    else if (flag === '--planted') args.planted = count(flag, value);
    else if (flag === '--json') args.json = value;
    else if (flag === '--paths') {
      const list = value.split(',').filter(Boolean);
      const bad = list.find((p) => !isPath(p));
      if (bad !== undefined) throw new MaskPathsError(`unknown path: ${bad}`);
      args.paths = list as MaskPath[];
    } else throw new MaskPathsError(`unknown option: ${flag}`);
  }
  if (args.planted === undefined) {
    if (args.base === undefined) throw new MaskPathsError('--base <checkout> is required (or --planted <n>)');
    if ((args.cache === undefined) === (args.files === undefined)) throw new MaskPathsError('give one of --cache and --files');
    if (args.generated !== undefined && args.files === undefined) throw new MaskPathsError('--generated goes with --files');
  }
  return args;
}

/** One count line: `<path>: items <n> equal <n> masks-more <n> MASKS-LESS <n> unpaired <n>`. */
export const countLine = (path: MaskPath, c: PathCount): string =>
  `${path}: items ${c.items} equal ${c.equal} masks-more ${c.masksMore} MASKS-LESS ${c.masksLess} unpaired ${c.unpaired}`;

export const plantedLine = (o: PlantedOutcome): string =>
  `planted: ${o.documents} documents ${o.secrets} secrets reveals ${o.reveals.length} excepted ${o.excepted.length} stale ${o.stale.length} defaults-shown ${o.defaults - o.defaultsHidden}/${o.defaults}`;

async function main(): Promise<void> {
  const args = parseMaskPathsArgs(process.argv.slice(2));
  if (args.planted !== undefined) {
    const paths = args.paths ?? [...MASK_PATHS];
    const outcome = await plantedReveals(args.root, plantedCases(args.seed, args.planted), paths);
    const byFamily = new Map<string, number>();
    for (const r of outcome.reveals) byFamily.set(`${r.family} ${r.path} ${r.vendor}`, (byFamily.get(`${r.family} ${r.path} ${r.vendor}`) ?? 0) + 1);
    for (const [k, n] of [...byFamily].sort()) console.log(`reveal ${k}: ${n}`);
    const excepted = new Map<string, number>();
    for (const r of outcome.excepted) excepted.set(`${r.family} ${r.path}`, (excepted.get(`${r.family} ${r.path}`) ?? 0) + 1);
    for (const [k, n] of [...excepted].sort()) console.log(`excepted ${k}: ${n}`);
    for (const s of outcome.stale) console.log(`stale ${s}`);
    console.log(plantedLine(outcome));
    if (args.json) writeFileSync(resolve(args.json), `${JSON.stringify(outcome, null, 2)}\n`);
    process.exitCode = outcome.reveals.length > 0 || outcome.stale.length > 0 || outcome.defaultsHidden > 0 ? 1 : 0;
    return;
  }
  const base = args.base ?? '';
  const paths = args.paths ?? [...(args.files !== undefined ? MASK_PATHS : CORPUS_PATHS)];
  const source: MaskPathsSource =
    args.cache !== undefined
      ? { cache: args.cache }
      : { files: args.files ?? '', ...(args.generated ? { generated: { count: args.generated, seed: args.seed } } : {}) };
  const result = await maskPaths(base, args.head, source, paths);
  for (const d of result.differences) console.log(`${d.key} ${d.line} ${d.output} ${d.kind}`);
  console.log(`${result.files} files`);
  for (const path of paths) console.log(countLine(path, result.counts[path]));
  if (args.json) writeFileSync(resolve(args.json), `${JSON.stringify(result, null, 2)}\n`);
  const less = paths.some((p) => result.counts[p].masksLess > 0);
  if (result.files === 0) console.error('no file was read');
  process.exitCode = less || result.files === 0 ? 1 : 0;
}

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    if (!(error instanceof MaskPathsError)) throw error;
    console.error(error.message);
    process.exitCode = 2;
  }
}
