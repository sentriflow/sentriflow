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
 */

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { Glob } from 'bun';
import { analyzeFile, renderMarkdown, type CorpusReport, type FileRecord, type SourceStatus } from './analyze';
import { parseArgs } from './args';
import { matchesSet, parseManifest } from './manifest';
import { buildSummary } from './summary';
import { loadCorpusRules } from './rules';
import type { FetchStatus } from './fetch';

const engineCommit = (): string => {
  const proc = Bun.spawnSync(['git', 'rev-parse', '--short=12', 'HEAD'], {
    cwd: join(import.meta.dir, '..', '..'),
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return proc.exitCode === 0 ? proc.stdout.toString().trim() : 'unknown';
};

/** Repo-relative paths matching a set's include globs (minus excludes), sorted. */
const listFiles = (root: string, include: string[], keep: (rel: string) => boolean): string[] => {
  const found = new Set<string>();
  for (const pattern of include) {
    for (const rel of new Glob(pattern).scanSync({ cwd: root, onlyFiles: true, dot: false })) {
      const posix = rel.split('\\').join('/');
      if (keep(posix)) found.add(posix);
    }
  }
  return [...found].sort();
};

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const manifest = parseManifest(await Bun.file(args.manifest).json());
  const cache = resolve(args.cache);
  const statusFile = join(cache, 'fetch-status.json');
  const fetchStatus: Record<string, FetchStatus> = existsSync(statusFile) ? await Bun.file(statusFile).json() : {};
  const rules = await loadCorpusRules();

  const files: FileRecord[] = [];
  const sources: SourceStatus[] = [];
  for (const source of manifest.sources) {
    if (args.only && !args.only.has(source.id)) continue;
    const root = join(cache, 'sources', source.id);
    const fetched = fetchStatus[source.id];
    const base = { id: source.id, repo: source.repo, commit: source.commit, license: source.license };
    if (fetched?.status !== 'ok' || !existsSync(root)) {
      sources.push({ ...base, status: 'failed', error: fetched?.error ?? 'not fetched', files: 0 });
      console.log(`skip ${source.id}: ${fetched?.error ?? 'not fetched'}`);
      continue;
    }
    let count = 0;
    for (const set of source.sets) {
      const paths = listFiles(root, set.include, (rel) => matchesSet(set, rel));
      const vendorRules = set.vendor === 'unsupported' ? [] : (rules.byVendor.get(set.vendor) ?? []);
      for (const rel of paths) {
        const full = join(root, rel);
        if (statSync(full).size === 0) continue;
        const buf = readFileSync(full);
        if (buf.includes(0)) continue; // binary
        const meta = { source: source.id, set: set.name, path: rel, kind: set.kind, vendor: set.vendor };
        files.push(analyzeFile(meta, buf.toString('utf8'), vendorRules));
        count++;
      }
      console.log(`${source.id}/${set.name}: ${paths.length} files (${set.vendor}, ${set.kind})`);
    }
    sources.push({ ...base, status: 'ok', files: count });
  }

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
