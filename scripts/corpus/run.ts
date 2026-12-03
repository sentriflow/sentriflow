#!/usr/bin/env bun
/**
 * Run the engine over the fetched corpus (gecko#43).
 *
 *   bun scripts/corpus/fetch.ts      # first
 *   bun scripts/corpus/run.ts [--cache .corpus-cache] [--out .corpus-cache/results] [--only id1,id2]
 *
 * For every file: vendor detection vs the expected vendor, a parse with the
 * expected vendor (warnings by code, crashes, time), and every rule defined in
 * rules-default (shipped or not) that applies to that vendor. Files are
 * processed one at a time. Writes results.json, report.md and summary.json to --out.
 * A `path` source (the community configs) is read from this repository, not the cache.
 */

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { analyzeFile, renderMarkdown, type CorpusReport, type FileRecord, type SourceStatus } from './analyze';
import { parseArgs } from './args';
import { isPathSource, parseManifest, sourceFiles, sourceRoot, type CorpusManifest } from './manifest';
import { buildSummary } from './summary';
import { loadCorpusRules, type CorpusRules } from './rules';
import type { FetchStatus } from './fetch';

const REPO_ROOT = join(import.meta.dir, '..', '..');

const engineCommit = (): string => {
  const proc = Bun.spawnSync(['git', 'rev-parse', '--short=12', 'HEAD'], {
    cwd: REPO_ROOT,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return proc.exitCode === 0 ? proc.stdout.toString().trim() : 'unknown';
};

export interface CorpusRunOptions {
  cache: string;
  /** What a `path` source resolves against. */
  repoRoot: string;
  fetchStatus: Readonly<Record<string, FetchStatus>>;
  rules: CorpusRules;
  /** Restrict to these source ids. */
  only?: ReadonlySet<string>;
  log?: (line: string) => void;
}

/**
 * Analyses every file of every source. A git source is read from its checkout under the cache and
 * reported as failed when it was not fetched; a `path` source is read in place from the repository
 * and reported only when it holds at least one file, so an empty one does not add to the source count.
 */
export function runCorpus(manifest: CorpusManifest, options: CorpusRunOptions): { files: FileRecord[]; sources: SourceStatus[] } {
  const log = options.log ?? ((line: string) => console.log(line));
  const files: FileRecord[] = [];
  const sources: SourceStatus[] = [];
  for (const source of manifest.sources) {
    if (options.only && !options.only.has(source.id)) continue;
    const root = sourceRoot(source, options.cache, options.repoRoot);
    const local = isPathSource(source);
    const base = local
      ? { id: source.id, path: source.path, license: source.license }
      : { id: source.id, repo: source.repo, commit: source.commit, license: source.license };
    const fetched = options.fetchStatus[source.id];
    if (!local && (fetched?.status !== 'ok' || !existsSync(root))) {
      sources.push({ ...base, status: 'failed', error: fetched?.error ?? 'not fetched', files: 0 });
      log(`skip ${source.id}: ${fetched?.error ?? 'not fetched'}`);
      continue;
    }
    let count = 0;
    for (const set of source.sets) {
      const paths = existsSync(root) ? sourceFiles(source, root, set) : [];
      const vendorRules = set.vendor === 'unsupported' ? [] : (options.rules.byVendor.get(set.vendor) ?? []);
      for (const rel of paths) {
        const full = join(root, rel);
        if (statSync(full).size === 0) continue;
        const buf = readFileSync(full);
        if (buf.includes(0)) continue; // binary
        const meta = { source: source.id, set: set.name, path: rel, kind: set.kind, vendor: set.vendor };
        files.push(analyzeFile(meta, buf.toString('utf8'), vendorRules));
        count++;
      }
      if (!local || paths.length > 0) log(`${source.id}/${set.name}: ${paths.length} files (${set.vendor}, ${set.kind})`);
    }
    if (local && count === 0) {
      log(`skip ${source.id}: no files yet in ${source.path}`);
      continue;
    }
    sources.push({ ...base, status: 'ok', files: count });
  }
  return { files, sources };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const manifest = parseManifest(await Bun.file(args.manifest).json());
  const cache = resolve(args.cache);
  const statusFile = join(cache, 'fetch-status.json');
  const fetchStatus: Record<string, FetchStatus> = existsSync(statusFile) ? await Bun.file(statusFile).json() : {};
  const rules = await loadCorpusRules();
  const { files, sources } = runCorpus(manifest, { cache, repoRoot: REPO_ROOT, fetchStatus, rules, ...(args.only ? { only: args.only } : {}) });

  const report: CorpusReport = {
    generatedAt: new Date().toISOString(),
    engineCommit: engineCommit(),
    sources,
    rules: rules.info,
    ruleSets: Object.fromEntries([...rules.byVendor].map(([v, list]) => [v, list.map((r) => r.id)])),
    files,
  };
  const out = resolve(args.out);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, 'results.json'), `${JSON.stringify(report, null, 1)}\n`);
  writeFileSync(join(out, 'report.md'), renderMarkdown(report));
  writeFileSync(join(out, 'summary.json'), `${JSON.stringify(buildSummary(report), null, 1)}\n`);
  console.log(`\n${files.length} files -> ${join(out, 'report.md')}`);
  if (files.length === 0) {
    console.error('no corpus files were analysed: run scripts/corpus/fetch.ts first');
    process.exitCode = 1;
  }
}

if (import.meta.main) await main();
