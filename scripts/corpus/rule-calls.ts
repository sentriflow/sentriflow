#!/usr/bin/env bun
/**
 * Counts rule calls, and checks that a config-scope rule gives the results it gave when it ran on every node.
 *
 *   bun scripts/corpus/rule-calls.ts [--root <engine checkout>] (--cache .corpus-cache | --files <dir>)
 *                                    [--json <file>] [--equivalence] [--candidates]
 *
 * The engine is loaded from `--root` (full-results.ts), and each file is parsed with its set's expected
 * vendor and run with every rule defined for that vendor. Every rule's `check` is wrapped to count calls
 * and empty returns; the wrapped copy keeps every other field, so the engine indexes it as the original.
 * `--files <dir>` reads `<dir>/<vendor id>/<file>`, or one vendor's directory. Prints counts, source ids,
 * rule ids and file keys only, never configuration text.
 *
 * Default output is one line: `calls <n> empty <n> | selector <n> | selector-less <n> empty <n> |
 * config-scope <n>`, then one line per vendor. `--equivalence` prints `equivalent: <rules> config-scope
 * rules, <files> files`, or each difference, and exits 1 on any. `--candidates` lists the selector-less
 * rules without a scope whose results never came from more than one node of a file.
 */

import { basename, dirname, resolve } from 'path';
import type { ConfigNode, IRule } from '@sentriflow/core';
import { corpusFiles, fixtureFiles, loadEngine, REPO_ROOT, type CorpusFile, type Engine } from './full-results';

export interface CallCount {
  calls: number;
  empty: number;
}

export interface RuleCallCount extends CallCount {
  /** Which counter the rule's calls fall under. */
  kind: 'selector' | 'selector-less' | 'config-scope';
  /** The most nodes of one file that a result of this rule came from. */
  maxNodesWithResults: number;
  /** Every result of this rule, in every file, came from the file's first top-level statement. */
  onlyAtFirstStatement: boolean;
}

export interface CallStats {
  files: number;
  nodes: number;
  total: CallCount;
  withSelector: CallCount;
  selectorLess: CallCount;
  configScope: CallCount;
  byVendor: Record<string, CallCount>;
  perRule: Record<string, RuleCallCount>;
}

export type CallSource = { cache: string } | { files: string };

export interface CallOptions {
  /** Run these rules for every file instead of the vendor's own rules. */
  rules?: unknown[];
  /** Receives every result of the counted runs as JSON, in engine order, for a comparison with an uncounted run. */
  results?: string[];
}

const none = (): CallCount => ({ calls: 0, empty: 0 });

const isConfigScope = (rule: IRule): boolean => (rule as { scope?: unknown }).scope === 'config';
const hasSelector = (rule: IRule): boolean => !!rule.selector || (rule.selectors?.length ?? 0) > 0;

/** The files of a source: the corpus under a cache, or `<dir>/<vendor id>/<file>` fixtures. */
function sourceFilesOf(engine: Engine, source: CallSource): CorpusFile[] {
  if ('cache' in source) return corpusFiles(source.cache);
  const vendors = new Set(engine.core.getAvailableVendors());
  let dir = resolve(source.files);
  let only: string | undefined;
  if (vendors.has(basename(dir))) {
    only = basename(dir);
    dir = dirname(dir);
  }
  return fixtureFiles((id) => vendors.has(id) && (only === undefined || id === only), dir);
}

/** The file's top-level statements, with virtual-root groups flattened. */
function topLevel(ast: ConfigNode[]): ConfigNode[] {
  const out: ConfigNode[] = [];
  for (const n of ast) {
    if (n.type === 'virtual_root') out.push(...n.children);
    else out.push(n);
  }
  return out;
}

function rulesFor(engine: Engine, vendor: string, options: CallOptions): IRule[] {
  if (options.rules) {
    return (options.rules as IRule[]).filter((r) => engine.core.ruleAppliesToVendor(r, vendor));
  }
  return engine.rulesByVendor.get(vendor) ?? [];
}

/** Wraps every rule's `check` to count its calls and empty returns, and where its results came from. */
export async function ruleCalls(root: string, source: CallSource, options: CallOptions = {}): Promise<CallStats> {
  const engine = await loadEngine(root);
  const toResults = engine.core.toRuleResults;
  const stats: CallStats = {
    files: 0,
    nodes: 0,
    total: none(),
    withSelector: none(),
    selectorLess: none(),
    configScope: none(),
    byVendor: {},
    perRule: {},
  };
  const ensure = (id: string, kind: RuleCallCount['kind'] = 'selector'): RuleCallCount =>
    (stats.perRule[id] ??= { kind, calls: 0, empty: 0, maxNodesWithResults: 0, onlyAtFirstStatement: true });

  let vendor = '';
  let first: ConfigNode | undefined;
  let fromNodes = new Map<string, Set<ConfigNode>>();
  const wrapped = new Map<IRule, IRule>();
  const wrap = (rule: IRule): IRule => {
    let copy = wrapped.get(rule);
    if (copy) return copy;
    const bucket = isConfigScope(rule) ? stats.configScope : hasSelector(rule) ? stats.withSelector : stats.selectorLess;
    const rec = ensure(rule.id, bucket === stats.configScope ? 'config-scope' : bucket === stats.selectorLess ? 'selector-less' : 'selector');
    copy = {
      ...rule,
      check: (node, context) => {
        const count = (empty: boolean): void => {
          for (const c of [stats.total, bucket, stats.byVendor[vendor] ?? (stats.byVendor[vendor] = none()), rec]) {
            c.calls++;
            if (empty) c.empty++;
          }
        };
        let out;
        try {
          out = rule.check(node, context);
        } catch (err) {
          count(false);
          throw err;
        }
        const results = toResults(out);
        count(results.length === 0);
        if (results.length > 0) {
          let set = fromNodes.get(rule.id);
          if (!set) fromNodes.set(rule.id, (set = new Set()));
          set.add(node);
          if (node !== first) rec.onlyAtFirstStatement = false;
        }
        return out;
      },
    };
    wrapped.set(rule, copy);
    return copy;
  };

  const countNodes = (nodes: ConfigNode[]): number => nodes.reduce((n, c) => n + 1 + countNodes(c.children), 0);

  for (const file of sourceFilesOf(engine, source)) {
    const parser = new engine.core.SchemaAwareParser({ vendor: engine.core.getVendor(file.vendor) });
    let ast: ConfigNode[];
    try {
      ast = parser.parse(file.text);
    } catch {
      continue;
    }
    vendor = file.vendor;
    first = topLevel(ast)[0];
    fromNodes = new Map();
    stats.files++;
    stats.nodes += countNodes(ast);
    const found = new engine.core.RuleEngine().run(ast, rulesFor(engine, file.vendor, options).map(wrap));
    if (options.results) for (const r of found) options.results.push(JSON.stringify(r));
    for (const [id, set] of fromNodes) {
      const rec = ensure(id);
      rec.maxNodesWithResults = Math.max(rec.maxNodesWithResults, set.size);
    }
  }
  return stats;
}

const withoutScope = (rule: IRule): IRule => {
  const copy = { ...rule } as Record<string, unknown>;
  delete copy.scope;
  delete copy.anchor;
  return copy as unknown as IRule;
};

/**
 * For each file, the engine's results for the config-scope rules against the results of the same rules with
 * `scope` and `anchor` removed (so the rule runs on every node it matched before). One line per difference:
 * the file key and the rule id.
 */
export async function scopeEquivalence(root: string, source: CallSource, options: CallOptions = {}): Promise<string[]> {
  const engine = await loadEngine(root);
  const out: string[] = [];
  for (const file of sourceFilesOf(engine, source)) {
    const rules = rulesFor(engine, file.vendor, options).filter(isConfigScope);
    if (rules.length === 0) continue;
    const run = (list: IRule[]): Map<string, string[]> => {
      const parser = new engine.core.SchemaAwareParser({ vendor: engine.core.getVendor(file.vendor) });
      const byRule = new Map<string, string[]>(rules.map((r) => [r.id, []]));
      let ast: ConfigNode[];
      try {
        ast = parser.parse(file.text);
      } catch {
        return byRule;
      }
      for (const r of new engine.core.RuleEngine().run(ast, list)) {
        (byRule.get(r.ruleId) ?? []).push(JSON.stringify([r.passed, r.level, r.loc ?? null, r.nodeId, r.message]));
      }
      return byRule;
    };
    const scoped = run(rules);
    const plain = run(rules.map(withoutScope));
    for (const rule of rules) {
      if (JSON.stringify(scoped.get(rule.id)) !== JSON.stringify(plain.get(rule.id))) out.push(`${file.key} ${rule.id}`);
    }
  }
  return out;
}

/** Selector-less rules without a scope whose results never came from more than one node of a file. */
export function candidates(stats: CallStats): string[] {
  return Object.entries(stats.perRule)
    .filter(([, r]) => r.kind === 'selector-less' && r.maxNodesWithResults <= 1)
    .map(([id]) => id)
    .sort();
}

// ---------------------------------------------------------------------------
// Command line

interface Args {
  root: string;
  source: CallSource;
  json?: string;
  equivalence: boolean;
  candidates: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = { root: REPO_ROOT, source: { cache: '.corpus-cache' }, equivalence: false, candidates: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === '--equivalence') args.equivalence = true;
    else if (flag === '--candidates') args.candidates = true;
    else if (flag === '--root' || flag === '--cache' || flag === '--files' || flag === '--json') {
      const value = argv[++i];
      if (value === undefined) throw new Error(`${flag} needs a value`);
      if (flag === '--root') args.root = value;
      else if (flag === '--cache') args.source = { cache: value };
      else if (flag === '--files') args.source = { files: value };
      else args.json = value;
    } else throw new Error(`unknown option: ${flag ?? ''}`);
  }
  return args;
}

const line = (s: CallStats): string =>
  `calls ${s.total.calls} empty ${s.total.empty} | selector ${s.withSelector.calls} | ` +
  `selector-less ${s.selectorLess.calls} empty ${s.selectorLess.empty} | config-scope ${s.configScope.calls}`;

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (args.equivalence) {
    const engine = await loadEngine(args.root);
    const diffs = await scopeEquivalence(args.root, args.source);
    if (diffs.length > 0) {
      for (const d of diffs) console.log(d);
      process.exit(1);
    }
    const rules = new Set<string>();
    for (const list of engine.rulesByVendor.values()) for (const r of list) if (isConfigScope(r)) rules.add(r.id);
    const stats = await ruleCalls(args.root, args.source);
    console.log(`equivalent: ${rules.size} config-scope rules, ${stats.files} files`);
    return;
  }
  const stats = await ruleCalls(args.root, args.source);
  if (args.json) await Bun.write(args.json, `${JSON.stringify(stats, null, 2)}\n`);
  if (args.candidates) {
    for (const id of candidates(stats)) console.log(id);
    return;
  }
  console.log(line(stats));
  for (const [vendor, c] of Object.entries(stats.byVendor).sort(([a], [b]) => (a < b ? -1 : 1))) {
    console.log(`${vendor} calls ${c.calls} empty ${c.empty}`);
  }
}

if (import.meta.main) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
