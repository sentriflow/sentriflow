#!/usr/bin/env bun
/**
 * Fetch the corpus sources listed in corpus.json into a git-ignored cache.
 *
 *   bun scripts/corpus/fetch.ts [--cache .corpus-cache] [--only id1,id2]
 *
 * Each source is fetched at its pinned commit with a shallow, blob-less,
 * sparse checkout of only the manifest globs. A failing source is recorded in
 * <cache>/fetch-status.json and skipped; the others continue. A `path` source is
 * a folder of this repository: there is nothing to fetch, and run.ts reads it in place.
 */

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { isPathSource, parseManifest, sparsePatterns, type RepoSource } from './manifest';
import { parseArgs } from './args';

export interface FetchStatus {
  status: 'ok' | 'failed';
  error?: string;
  fetchedAt: string;
}

const git = (args: string[], cwd?: string): string => {
  const proc = Bun.spawnSync(['git', ...args], { cwd, stdout: 'pipe', stderr: 'pipe' });
  if (proc.exitCode !== 0) {
    const err = proc.stderr.toString().trim().split('\n').slice(-2).join(' ');
    throw new Error(`git ${args[0] ?? ''} failed: ${err}`);
  }
  return proc.stdout.toString().trim();
};

const MARKER = 'corpus-pinned';

/** Already checked out at this commit with these patterns. */
const isCurrent = (dir: string, marker: string): boolean => {
  const file = join(dir, '.git', MARKER);
  if (!existsSync(file) || readFileSync(file, 'utf8') !== marker) return false;
  try {
    return git(['rev-parse', 'HEAD'], dir) === marker.split('\n')[0];
  } catch {
    return false;
  }
};

function fetchSource(dir: string, source: RepoSource): void {
  const patterns = `${sparsePatterns(source).join('\n')}\n`;
  const marker = `${source.commit}\n${patterns}`;
  if (isCurrent(dir, marker)) return;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  git(['init', '-q'], dir);
  mkdirSync(join(dir, '.git', 'info'), { recursive: true });
  git(['remote', 'add', 'origin', source.repo], dir);
  git(['config', 'gc.auto', '0'], dir);
  git(['config', 'core.sparseCheckout', 'true'], dir);
  git(['config', 'core.sparseCheckoutCone', 'false'], dir);
  writeFileSync(join(dir, '.git', 'info', 'sparse-checkout'), patterns);
  git(['fetch', '-q', '--depth', '1', '--filter=blob:none', 'origin', source.commit], dir);
  git(['checkout', '-q', '--detach', 'FETCH_HEAD'], dir);
  writeFileSync(join(dir, '.git', MARKER), marker);
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const manifest = parseManifest(await Bun.file(args.manifest).json());
  const cache = resolve(args.cache);
  mkdirSync(join(cache, 'sources'), { recursive: true });
  const statusFile = join(cache, 'fetch-status.json');
  const status: Record<string, FetchStatus> = existsSync(statusFile) ? await Bun.file(statusFile).json() : {};

  for (const source of manifest.sources) {
    if (args.only && !args.only.has(source.id)) continue;
    if (isPathSource(source)) {
      console.log(`skip ${source.id}: read in place from ${source.path}`);
      continue;
    }
    const dir = join(cache, 'sources', source.id);
    process.stdout.write(`fetch ${source.id} @ ${source.commit.slice(0, 12)} ... `);
    try {
      fetchSource(dir, source);
      status[source.id] = { status: 'ok', fetchedAt: new Date().toISOString() };
      console.log('ok');
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      status[source.id] = { status: 'failed', error: message, fetchedAt: new Date().toISOString() };
      rmSync(dir, { recursive: true, force: true });
      console.log(`FAILED: ${message}`);
    }
  }
  writeFileSync(statusFile, `${JSON.stringify(status, null, 2)}\n`);
  if (!Object.values(status).some((s) => s.status === 'ok')) process.exitCode = 1;
}

if (import.meta.main) await main();
