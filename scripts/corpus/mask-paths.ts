#!/usr/bin/env bun
/**
 * Every masking path as a differential between two engines, and planted secrets on every path of one.
 *
 *   bun scripts/corpus/mask-paths.ts --base <checkout> [--head <checkout>] --cache <dir> [--paths T,W,...] [--json <file>]
 *   bun scripts/corpus/mask-paths.ts --base <checkout> [--head <checkout>] --files <dir> [--generated <n>] [--seed <n>] [--paths ...]
 *   bun scripts/corpus/mask-paths.ts [--root <checkout>] --planted <n> [--seed <n>] [--paths ...] [--json <file>]
 *
 * The paths, each one way a secret leaves the engine:
 *   T   `maskSecretText` of every source line (split at `\n`, a trailing `\r` dropped), in the context the engine's
 *       tree gives the line (SNMP section, nested, all part of another secret's value); a line no node starts
 *       on is read with no context
 *   W   `maskSecretWords` of the same lines
 *   S   the same lines with the spans of `secretSpans` masked
 *   O   the same lines masked from `secretValueOffset` to their end
 *   M   the message and remediation of every result of `scan()` (every rule that applies to the vendor, and
 *       probe rules that echo a node's id and words, its last word and its children's ids, and one that
 *       quotes a node's id in its remediation alone)
 *   N   the node id of every result
 *   Z0  `sanitizeConfig` with `keepText` false, line by line; Z1 the same with `keepText` true
 *   F   the text the SARIF builder hashes into each failed result's `primaryLocationLineHash`, from the
 *       CLI's own `sarifHashInput`, given the lines the scan masked (`maskedLinesOf` of the scan's
 *       document) where the CLI has that function, else the source lines (a checkout without
 *       `sarifHashInput`, such as 0.18.0, gets the 0.18.0 builder's text: the line's words masked, then
 *       the SNMP retry against the node id). Each file's SARIF document is built too, and its hashes must
 *       be the sha256 of those texts, so F is what the builder hashes; for planted secrets the SARIF
 *       document is searched as well
 *   P   the playground: each checkout's bundles built with its scripts/browser-bundle.ts and run in an
 *       empty `vm` context; the `scanConfig` messages and the `sanitizeForShare` text (both modes)
 *
 * Differential (`--base`, `--head`): the corpus (`--cache`) or the files of `--files <dir>/<vendor id>/`,
 * plus `--generated <n>` planted cases (mask-cases.ts) from `--seed`. Results pair by rule id, start
 * line and occurrence; sanitised lines and masked lines pair by line. Each pair is classified as in
 * mask-diff.ts (`classify`): MASKS-LESS when head shows some piece more often than base. A sanitised
 * line shows the pieces of the input line it still holds (placeholders are not input). A path whose head
 * output on a file is empty or failed (it threw; for F, the SARIF hashes are not those of the hash
 * inputs) where base gave output counts as an error. Prints one line per difference (key, 1-based line,
 * path, class) and one count line per path; exits 1 on MASKS-LESS, an unpaired item or an error.
 * P runs on `--files` only.
 *
 * Planted (`--planted <n>`): the engine at `--root` runs every path over `n` planted cases. A reveal is a
 * planted secret, or any nine-character run of it, in a path's output. scripts/corpus/mask-exceptions.json
 * lists the reveals known at 0.18.0 by family, shape (mask-cases.ts `shape`) and path; those are
 * excepted, and a listed shape and path that no reveal matched is stale. Every path must give output on
 * every case (none empty or failed). The default communities of a case must stay shown on W, S, M, N,
 * Z0, Z1 and F, where 0.18.0 shows them. Exits 1 on an unexcepted reveal, a stale exception, an empty
 * or failed path, or a hidden default.
 *
 * Prints keys, families, vendors, paths, counts and line numbers only; never configuration text or a
 * planted value.
 */

import { createHash } from 'crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import vm from 'vm';
import type { ConfigDocument, ConfigNode, IRule, RuleResult } from '@sentriflow/core';
import { REPO_ROOT, corpusFiles, fixtureFiles, loadEngine, parseFile, type CorpusFile, type Engine } from './full-results';
import { textLines, PIECE_SEPARATORS } from './invariants';
import { classify, type MaskClass, type MaskDifference } from './mask-diff';
import { MASK_FAMILIES, differentialCases, hasWord, plantedCases, type MaskFamily, type PlantedCase } from './mask-cases';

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
  /** Files where head's output on this path is empty or failed and base's is not. */
  errors: number;
}

/** A difference on one path (`line` 1-based; for a result, its start line). */
export interface PathDifference extends Omit<MaskDifference, 'output' | 'kind'> {
  output: MaskPath;
  kind: MaskClass | 'unpaired' | 'error';
}

/** Reveals known at 0.18.0: every listed shape of the family on every listed path. */
export interface MaskException {
  family: MaskFamily;
  /** `PlantedCase.shape` values. */
  shapes: string[];
  paths: MaskPath[];
  /** Why the value shows. */
  why: string;
  /** What change closes it. */
  until: string;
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

/**
 * A rule that masks its own node id and message and quotes the node's line in its remediation only, as a
 * rule that masks what it prints but not its advice would: the remediation is masked alone.
 */
const REMEDIATION_PROBE: IRule = {
  id: 'MASK-PROBE-REMEDIATION',
  metadata: { level: 'warning', obu: 'mask-paths', owner: 'mask-paths' },
  check: (node) =>
    node.params.length < 2
      ? { passed: true, message: '', ruleId: 'MASK-PROBE-REMEDIATION', nodeId: node.type, level: 'warning', loc: node.loc }
      : { passed: false, message: 'Store the value as a secret.', remediation: `Replace "${node.id}".`, ruleId: 'MASK-PROBE-REMEDIATION', nodeId: node.type, level: 'warning', loc: node.loc },
};

export const PROBE_RULES: readonly IRule[] = [
  probe('MASK-PROBE-ID', (node) => `${node.id} [${node.params.join('|')}]`),
  probe('MASK-PROBE-LAST', (node) => node.params[node.params.length - 1] ?? null),
  probe('MASK-PROBE-CHILDREN', (node) => (node.children.length > 0 ? node.children.map((c) => c.id).join('; ') : null)),
  REMEDIATION_PROBE,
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

type Finding = { ruleId: string; message: string; loc?: { startLine: number } };

interface FileOutputs {
  /** Per 0-based source line, every line of the text. */
  lines: Map<number, LineOutputs>;
  /** How many lines the engine's context walk gave: none means the walk read nothing. */
  walked: number;
  results: RuleResult[];
  /** Per sanitiser mode, the output lines; null when it threw. */
  Z0: string[] | null;
  Z1: string[] | null;
  /** The SARIF hash input per failed result's index. */
  F: Map<number, string>;
  /** The SARIF document (planted runs), and whether its hashes are not those of the hash inputs. */
  sarif: string;
  sarifFailed: boolean;
  /** The playground: findings (null when it threw) and the sanitised text of each mode (null when it threw). */
  P?: { findings: Finding[] | null; shared: Array<string[] | null> };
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

const lineOutputs = (engine: Engine, line: string, context: { snmp?: boolean; nested?: boolean; whole?: boolean }): LineOutputs => {
  const m = engine.secretMask;
  const offset = m.secretValueOffset(line, context);
  return {
    T: m.maskSecretText(line, context),
    W: m.maskSecretWords(line, context),
    S: spansMasked(line, m.secretSpans(line, context), m.SECRET_MASK),
    O: offset < 0 ? line : line.slice(0, offset) + m.SECRET_MASK,
  };
};

/** The file path every SARIF document here names: a `<...>` path is fingerprinted as written. */
const SARIF_PATH = '<case>';

const normalise = (text: string): string => text.trim().replace(/\s+/g, ' ');

/** The 0.18.0 SARIF builder's hash input, for a checkout whose CLI does not export `sarifHashInput`. */
const relHashInput = (engine: Engine, result: RuleResult, lines: readonly string[], fpPath: string): string => {
  const { maskSecretWords, SECRET_MASK } = engine.secretMask;
  const fingerprintLine = (lineText: string, nodeId: string): string => {
    const line = normalise(maskSecretWords(lineText));
    const at = nodeId.indexOf(SECRET_MASK);
    if (at < 0 || line.includes(SECRET_MASK)) return line;
    const shown = normalise(nodeId.slice(0, at));
    if (shown === '' || !line.startsWith(shown)) return line;
    const snmp = normalise(maskSecretWords(lineText, { snmp: true }));
    return snmp.includes(SECRET_MASK) ? snmp : `${shown} ${SECRET_MASK}`;
  };
  const lineText = result.loc ? lines[result.loc.startLine] : undefined;
  const where = result.absent
    ? ''
    : lineText !== undefined && lineText.trim() !== ''
      ? fingerprintLine(lineText, result.nodeId)
      : normalise(result.nodeId);
  return `${result.ruleId}\n${normalise(result.message).replace(/\d+/g, '#')}\n${where}\n${fpPath}`;
};

/** A CLI that fingerprints source lines (before it read the scan's masked lines). */
interface SourceLinesSarif {
  sarifHashInput?: (result: RuleResult, lines: readonly string[] | undefined, fpPath: string) => string;
  buildMultiFileSarif: (files: Array<{ filePath: string; results: RuleResult[]; content: string }>) => unknown;
}

/** One file's SARIF hash inputs and document, as the checkout's CLI makes them. */
interface SarifOf {
  input: (result: RuleResult) => string;
  build: () => unknown;
}

/**
 * The SARIF hash input of each failed result and the file's SARIF document: from the lines the scan
 * masked where the CLI reads them (`maskedLinesOf`), else from the source lines with the CLI's own
 * `sarifHashInput`, else with the 0.18.0 builder's text.
 */
const sarifOf = (engine: PathEngine, file: PathFile, document: ConfigDocument | null, failed: RuleResult[]): SarifOf => {
  const sarif = engine.sarif;
  if (typeof (sarif as Partial<SarifModule>).maskedLinesOf === 'function') {
    const maskedLines = sarif.maskedLinesOf(document, failed);
    return {
      input: (r) => sarif.sarifHashInput(r, maskedLines, SARIF_PATH),
      build: () => sarif.buildMultiFileSarif([{ filePath: SARIF_PATH, results: failed, maskedLines }]),
    };
  }
  const old = sarif as unknown as SourceLinesSarif;
  const lines = file.text.split(/\r\n|\r|\n/);
  const own = old.sarifHashInput;
  return {
    input: typeof own === 'function' ? (r) => own(r, lines, SARIF_PATH) : (r) => relHashInput(engine, r, lines, SARIF_PATH),
    build: () => old.buildMultiFileSarif([{ filePath: SARIF_PATH, results: failed, content: file.text }]),
  };
};

const sha = (text: string): string => createHash('sha256').update(text).digest('hex').slice(0, 32);

/** The partial fingerprints of a SARIF document, without their occurrence suffix. */
const sarifHashes = (sarif: unknown): string[] => {
  const runs = (sarif as { runs?: Array<{ results?: Array<{ partialFingerprints?: { primaryLocationLineHash?: string } }> }> }).runs ?? [];
  return runs.flatMap((run) => (run.results ?? []).map((r) => (r.partialFingerprints?.primaryLocationLineHash ?? '').replace(/:\d+$/, '')));
};

const sanitised = (engine: Engine, file: PathFile, keepText: boolean): string[] | null => {
  try {
    return textLines(engine.core.sanitizeConfig(file.text, { vendorId: file.vendor, keepText }).text);
  } catch {
    return null;
  }
};

async function fileOutputs(
  engine: PathEngine,
  file: PathFile,
  paths: ReadonlySet<MaskPath>,
  probes: readonly IRule[] = PROBE_RULES
): Promise<FileOutputs> {
  const parsed = parseFile(engine, file.vendor, file.text);
  const out: FileOutputs = { lines: new Map(), walked: 0, results: [], Z0: null, Z1: null, F: new Map(), sarif: '', sarifFailed: false };
  if (paths.has('T') || paths.has('W') || paths.has('S') || paths.has('O')) {
    const contexts = engine.secretMask.lineSecretContexts(parsed.ast);
    const nested = engine.secretMask.nestedSecretLines(parsed.ast);
    out.walked = contexts.size;
    textLines(file.text).forEach((line, index) => {
      const scope = contexts.get(index);
      // a line that is all part of another secret's value (below a bare secret keyword) is read as one;
      // a line no node starts on has no context
      const context = scope ? { snmp: scope.snmp, nested: nested.has(index), ...(scope.whole ? { whole: true } : {}) } : {};
      out.lines.set(index, lineOutputs(engine, line, context));
    });
  }
  if ((paths.has('M') || paths.has('N') || paths.has('F')) && !parsed.crashed) {
    // the product pipeline (scan, vendor given, suppressions off), as full-results.ts --via scan
    const rules = [...(engine.rulesByVendor.get(file.vendor) ?? []), ...probes];
    const scanned = engine.core.scan(file.text, {
      vendor: engine.core.getVendor(file.vendor),
      rules: { forVendor: () => rules },
      engine: new engine.core.RuleEngine(),
      suppressions: false,
    });
    out.results = scanned.results;
    if (paths.has('F')) {
      const failed = out.results.filter((r) => !r.passed);
      const sarif = sarifOf(engine, file, scanned.document, failed);
      out.results.forEach((r, i) => {
        if (!r.passed) out.F.set(i, sarif.input(r));
      });
      try {
        const document = sarif.build();
        out.sarif = JSON.stringify(document);
        const emitted = sarifHashes(document).sort();
        const expected = [...out.F.values()].map(sha).sort();
        out.sarifFailed = emitted.length !== expected.length || emitted.some((h, i) => h !== expected[i]);
      } catch {
        out.sarifFailed = true;
      }
    }
  }
  if (paths.has('Z0')) out.Z0 = sanitised(engine, file, false);
  if (paths.has('Z1')) out.Z1 = sanitised(engine, file, true);
  if (paths.has('P')) {
    const pg = await playgroundOf(engine);
    let findings: Finding[] | null;
    try {
      findings = pg.scanConfig(file.text, file.vendor).findings ?? [];
    } catch {
      findings = null;
    }
    const shared = [false, true].map((keepText) => {
      try {
        return textLines(pg.sanitizeForShare(file.text, file.vendor, keepText).text);
      } catch {
        return null;
      }
    });
    out.P = { findings, shared };
  }
  return out;
}

const emptyText = (lines: readonly string[] | null): boolean => lines === null || lines.every((l) => l === '');

/** Whether a path gave no output, or failed, on a file. */
const failedOn = (out: FileOutputs, path: MaskPath): boolean => {
  switch (path) {
    case 'T':
    case 'W':
    case 'S':
    case 'O':
      return out.lines.size === 0 || out.walked === 0;
    case 'M':
    case 'N':
      return out.results.length === 0;
    case 'F':
      return out.sarifFailed || out.F.size === 0;
    case 'Z0':
      return emptyText(out.Z0);
    case 'Z1':
      return emptyText(out.Z1);
    case 'P':
      return !out.P || out.P.findings === null || out.P.shared.some(emptyText);
  }
};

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

const emptyCount = (): PathCount => ({ items: 0, equal: 0, masksMore: 0, masksLess: 0, unpaired: 0, errors: 0 });

class Tally {
  readonly counts = Object.fromEntries(MASK_PATHS.map((p) => [p, emptyCount()])) as Record<MaskPath, PathCount>;
  readonly differences: PathDifference[] = [];

  /** Compares one pair: masked forms with the mask as a separator, or sanitised forms read against `input`. */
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

  error(key: string, path: MaskPath): void {
    this.counts[path].errors++;
    this.differences.push({ key, line: 0, output: path, kind: 'error' });
  }
}

type Keyed = ReadonlyArray<{ k: string; line: number; text: string }>;

/** Pairs results by key and compares one field of each pair. */
const compareKeyed = (tally: Tally, key: string, path: MaskPath, base: Keyed, head: Keyed, mask: string): void => {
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

const keyedFindings = (list: readonly Finding[]): Keyed => {
  const keys = resultKeys(list);
  return list.map((f, i) => ({ k: keys[i] ?? '', line: f.loc?.startLine ?? -1, text: f.message }));
};

async function compareFile(tally: Tally, base: PathEngine, head: PathEngine, file: PathFile, paths: ReadonlySet<MaskPath>): Promise<void> {
  const b = await fileOutputs(base, file, paths);
  const h = await fileOutputs(head, file, paths);
  for (const path of paths) if (failedOn(h, path) && !failedOn(b, path)) tally.error(file.key, path);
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
  // a message is read with its remediation, which is masked as the message is
  const keyed = (out: FileOutputs, field: 'message' | 'nodeId'): Keyed => {
    const keys = resultKeys(out.results);
    return out.results.map((r, i) => ({ k: keys[i] ?? '', line: r.loc?.startLine ?? -1, text: field === 'message' ? `${r.message}\n${r.remediation ?? ''}` : String(r.nodeId) }));
  };
  if (paths.has('M')) compareKeyed(tally, file.key, 'M', keyed(b, 'message'), keyed(h, 'message'), mask);
  if (paths.has('N')) compareKeyed(tally, file.key, 'N', keyed(b, 'nodeId'), keyed(h, 'nodeId'), mask);
  if (paths.has('F')) {
    const inputs = (out: FileOutputs): Keyed => {
      const keys = resultKeys(out.results);
      return [...out.F].map(([i, text]) => ({ k: keys[i] ?? '', line: out.results[i]?.loc?.startLine ?? -1, text }));
    };
    compareKeyed(tally, file.key, 'F', inputs(b), inputs(h), mask);
  }
  if (paths.has('Z0')) compareLines(tally, file, 'Z0', b.Z0 ?? [], h.Z0 ?? [], mask);
  if (paths.has('Z1')) compareLines(tally, file, 'Z1', b.Z1 ?? [], h.Z1 ?? [], mask);
  if (paths.has('P') && b.P && h.P) {
    compareKeyed(tally, file.key, 'P', keyedFindings(b.P.findings ?? []), keyedFindings(h.P.findings ?? []), mask);
    for (const mode of [0, 1]) compareLines(tally, file, 'P', b.P.shared[mode] ?? [], h.P.shared[mode] ?? [], mask);
  }
}

/**
 * The planted cases of `--generated` as files: keyed `generated:<index>:<family>`, read as their `parseAs`;
 * then the differential-only cases (mask-cases.ts `differentialCases`), one for each round of the families.
 */
export const generatedFiles = (count: number, seed: number): PathFile[] => [
  ...[...plantedCases(seed, count)].map((c, i) => ({ key: `generated:${i}:${c.family}`, vendor: c.parseAs, text: c.text })),
  ...[...differentialCases(seed, Math.ceil(count / MASK_FAMILIES.length))].map((c, i) => ({
    key: `generated:${count + i}:${c.family}`,
    vendor: c.vendor,
    text: c.text,
  })),
];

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
  for (const file of files) await compareFile(tally, b, h, file, wanted);
  return { counts: tally.counts, differences: tally.differences, files: files.length };
}

/** Whether a differential run fails: some path masks less, has an unpaired item or an error, or no file was read. */
export const maskPathsFails = (counts: Record<MaskPath, PathCount>, paths: readonly MaskPath[], files: number): boolean =>
  files === 0 || paths.some((p) => counts[p].masksLess > 0 || counts[p].unpaired > 0 || counts[p].errors > 0);

// ---------------------------------------------------------------------------
// Planted secrets

export const EXCEPTIONS_FILE = join(import.meta.dir, 'mask-exceptions.json');

const isFamily = (v: unknown): v is MaskFamily => typeof v === 'string' && (MASK_FAMILIES as readonly string[]).includes(v);
const isPath = (v: unknown): v is MaskPath => typeof v === 'string' && (MASK_PATHS as readonly string[]).includes(v);
const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

export function parseExceptions(json: unknown): MaskException[] {
  if (!Array.isArray(json)) throw new MaskPathsError('mask-exceptions.json: not a list');
  return json.map((entry: unknown, i) => {
    const e = entry as Partial<Record<keyof MaskException, unknown>>;
    if (typeof entry !== 'object' || entry === null || !isFamily(e.family)) throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs a family`);
    if (!Array.isArray(e.shapes) || e.shapes.length === 0 || !e.shapes.every(isText)) {
      throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs a list of shapes`);
    }
    if (!Array.isArray(e.paths) || e.paths.length === 0 || !e.paths.every(isPath)) {
      throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs a list of paths`);
    }
    if (!isText(e.why) || !isText(e.until)) throw new MaskPathsError(`mask-exceptions.json: entry ${i} needs why and until`);
    return { family: e.family, shapes: e.shapes, paths: e.paths, why: e.why, until: e.until };
  });
}

export const loadExceptions = (file: string = EXCEPTIONS_FILE): MaskException[] => parseExceptions(JSON.parse(readFileSync(file, 'utf8')));

/** `<family> <shape> <path>`: what an exception covers, one key per listed shape and path. */
export const exceptionKey = (family: MaskFamily, shape: string, path: MaskPath): string => `${family} ${shape} ${path}`;

/** Every key the exceptions cover. */
export const exceptionKeys = (exceptions: readonly MaskException[]): Set<string> =>
  new Set(exceptions.flatMap((e) => e.shapes.flatMap((s) => e.paths.map((p) => exceptionKey(e.family, s, p)))));

export interface Reveal {
  family: MaskFamily;
  shape: string;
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
  /** `<family> <shape> <path>` of every listed shape and path that no reveal matched. */
  stale: string[];
  /** Paths that gave no output, or failed, on a case. */
  empty: Array<{ family: MaskFamily; shape: string; path: MaskPath; index: number }>;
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

/** Every output of one engine on one planted case, per path, and the paths that gave none. */
export async function plantedOutputs(engine: PathEngine, c: PlantedCase, paths: ReadonlySet<MaskPath>): Promise<{ text: Map<MaskPath, string>; failed: MaskPath[] }> {
  const file: PathFile = { key: 'planted', vendor: c.parseAs, text: c.text };
  // the children probe shows every section's children, a known gap of section messages: it runs on that family's cases only
  const probes = c.family === 'section-lists-children' ? PROBE_RULES : PROBE_RULES.filter((r) => r.id !== 'MASK-PROBE-CHILDREN');
  const out = await fileOutputs(engine, file, paths, probes);
  const text = new Map<MaskPath, string>();
  for (const path of ['T', 'W', 'S', 'O'] as const) {
    if (paths.has(path)) text.set(path, [...out.lines.values()].map((l) => l[path]).join('\n'));
  }
  if (paths.has('M')) text.set('M', out.results.map((r) => `${r.message}\n${r.remediation ?? ''}`).join('\n'));
  if (paths.has('N')) text.set('N', out.results.map((r) => r.nodeId).join('\n'));
  if (paths.has('Z0')) text.set('Z0', (out.Z0 ?? []).join('\n'));
  if (paths.has('Z1')) text.set('Z1', (out.Z1 ?? []).join('\n'));
  if (paths.has('F')) text.set('F', `${[...out.F.values()].join('\n')}\n${out.sarif}`);
  if (paths.has('P') && out.P) {
    text.set('P', [JSON.stringify(out.P.findings), ...out.P.shared.map((s) => (s ?? []).join('\n'))].join('\n'));
  }
  return { text, failed: [...paths].filter((p) => failedOn(out, p)) };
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
  const known = exceptionKeys(exceptions);
  const outcome: PlantedOutcome = { reveals: [], excepted: [], stale: [], empty: [], defaults: 0, defaultsHidden: 0, documents: 0, secrets: 0 };
  const matched = new Set<string>();
  const planted = new Set<string>();
  let index = 0;
  for (const c of cases) {
    const { text: outputs, failed } = await plantedOutputs(engine, c, wanted);
    for (const path of failed) outcome.empty.push({ family: c.family, shape: c.shape, path, index });
    const runs = c.secrets.flatMap(runsOf);
    for (const [path, text] of outputs) {
      const key = exceptionKey(c.family, c.shape, path);
      planted.add(key);
      if (runs.some((run) => text.includes(run))) {
        const reveal: Reveal = { family: c.family, shape: c.shape, path, vendor: c.vendor, index };
        if (known.has(key)) {
          outcome.excepted.push(reveal);
          matched.add(key);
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
  // a listed shape and path that was planted and never revealed is stale
  for (const key of known) if (planted.has(key) && !matched.has(key)) outcome.stale.push(key);
  // a listed path this run took whose shape the run never planted is stale too, unless too few cases ran to reach it
  for (const key of known) {
    const path = key.slice(key.lastIndexOf(' ') + 1) as MaskPath;
    if (wanted.has(path) && !planted.has(key) && outcome.documents >= MIN_CASES_FOR_EVERY_SHAPE) outcome.stale.push(key);
  }
  return outcome;
}

/** A run of this many cases plants every shape of every family (the families go round, then their shapes). */
export const MIN_CASES_FOR_EVERY_SHAPE = MASK_FAMILIES.length * maxShapes();

function maxShapes(): number {
  let max = 0;
  for (const family of MASK_FAMILIES) {
    let n = 0;
    for (const c of plantedCases(0, MASK_FAMILIES.length * 64)) if (c.family === family) n++;
    max = Math.max(max, n);
  }
  return max;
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

/** One count line: `<path>: items <n> equal <n> masks-more <n> MASKS-LESS <n> unpaired <n> errors <n>`. */
export const countLine = (path: MaskPath, c: PathCount): string =>
  `${path}: items ${c.items} equal ${c.equal} masks-more ${c.masksMore} MASKS-LESS ${c.masksLess} unpaired ${c.unpaired} errors ${c.errors}`;

export const plantedLine = (o: PlantedOutcome): string =>
  `planted: ${o.documents} documents ${o.secrets} secrets reveals ${o.reveals.length} excepted ${o.excepted.length} stale ${o.stale.length} ` +
  `defaults-shown ${o.defaults - o.defaultsHidden}/${o.defaults} empty ${o.empty.length}`;

/** Whether a planted run fails. */
export const plantedFails = (o: PlantedOutcome): boolean =>
  o.reveals.length > 0 || o.stale.length > 0 || o.defaultsHidden > 0 || o.empty.length > 0;

const tallyBy = <T>(items: readonly T[], key: (item: T) => string): Array<[string, number]> => {
  const out = new Map<string, number>();
  for (const item of items) out.set(key(item), (out.get(key(item)) ?? 0) + 1);
  return [...out].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
};

async function main(): Promise<void> {
  const args = parseMaskPathsArgs(process.argv.slice(2));
  if (args.planted !== undefined) {
    const paths = args.paths ?? [...MASK_PATHS];
    const outcome = await plantedReveals(args.root, plantedCases(args.seed, args.planted), paths);
    for (const [k, n] of tallyBy(outcome.reveals, (r) => `${r.family} ${r.shape} ${r.path}`)) console.log(`reveal ${k}: ${n}`);
    for (const [k, n] of tallyBy(outcome.empty, (r) => `${r.family} ${r.shape} ${r.path}`)) console.log(`empty ${k}: ${n}`);
    for (const [k, n] of tallyBy(outcome.excepted, (r) => `${r.family} ${r.path}`)) console.log(`excepted ${k}: ${n}`);
    for (const s of outcome.stale) console.log(`stale ${s}`);
    console.log(plantedLine(outcome));
    if (args.json) writeFileSync(resolve(args.json), `${JSON.stringify(outcome, null, 2)}\n`);
    process.exitCode = plantedFails(outcome) ? 1 : 0;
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
  if (result.files === 0) console.error('no file was read');
  process.exitCode = maskPathsFails(result.counts, paths, result.files) ? 1 : 0;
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
