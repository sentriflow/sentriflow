/**
 * Corpus manifest (scripts/corpus/corpus.json): public git repositories pinned
 * to a commit, and the path globs inside each one that hold configurations of
 * a known vendor. See gecko#43.
 */

import { Glob } from 'bun';
import { join } from 'path';
import { isValidVendor } from '@sentriflow/core';

/** 'device' = complete device configurations; 'syntax' = parser test snippets. */
export type SetKind = 'device' | 'syntax';

/** A supported vendor id, or 'unsupported' (detection must return no vendor). */
export type ExpectedVendor = string;

export interface CorpusSet {
  name: string;
  kind: SetKind;
  vendor: ExpectedVendor;
  include: string[];
  exclude: string[];
}

export interface CorpusSource {
  id: string;
  repo: string;
  commit: string;
  license: string;
  description: string;
  sets: CorpusSet[];
}

export interface CorpusManifest {
  sources: CorpusSource[];
}

export class CorpusManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CorpusManifestError';
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const str = (obj: Record<string, unknown>, key: string, where: string): string => {
  const v = obj[key];
  if (typeof v !== 'string' || v.trim() === '') {
    throw new CorpusManifestError(`${where}: "${key}" must be a non-empty string`);
  }
  return v;
};

const strList = (obj: Record<string, unknown>, key: string, where: string, required: boolean): string[] => {
  const v = obj[key];
  if (v === undefined && !required) return [];
  if (!Array.isArray(v) || (required && v.length === 0) || !v.every((s) => typeof s === 'string' && s !== '')) {
    throw new CorpusManifestError(`${where}: "${key}" must be a ${required ? 'non-empty ' : ''}list of strings`);
  }
  return v as string[];
};

const ID_RE = /^[a-z0-9][a-z0-9-]*$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const REPO_RE = /^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9._/-]+$/;

const parseSet = (raw: unknown, where: string): CorpusSet => {
  if (!isRecord(raw)) throw new CorpusManifestError(`${where}: set must be an object`);
  const name = str(raw, 'name', where);
  const kind = str(raw, 'kind', where);
  if (kind !== 'device' && kind !== 'syntax') {
    throw new CorpusManifestError(`${where}/${name}: "kind" must be "device" or "syntax"`);
  }
  const vendor = str(raw, 'vendor', where);
  if (vendor !== 'unsupported' && !isValidVendor(vendor)) {
    throw new CorpusManifestError(`${where}/${name}: unknown vendor "${vendor}"`);
  }
  const include = strList(raw, 'include', `${where}/${name}`, true);
  for (const g of include) {
    if (g.startsWith('/') || g.split('/').includes('..')) {
      throw new CorpusManifestError(`${where}/${name}: include glob must be repo-relative: ${g}`);
    }
  }
  return { name, kind, vendor, include, exclude: strList(raw, 'exclude', `${where}/${name}`, false) };
};

/** Validate the manifest JSON; throws CorpusManifestError on the first problem. */
export function parseManifest(raw: unknown): CorpusManifest {
  if (!isRecord(raw) || !Array.isArray(raw['sources'])) {
    throw new CorpusManifestError('manifest must have a "sources" list');
  }
  const seen = new Set<string>();
  const sources = raw['sources'].map((s, i): CorpusSource => {
    if (!isRecord(s)) throw new CorpusManifestError(`sources[${i}] must be an object`);
    const id = str(s, 'id', `sources[${i}]`);
    if (!ID_RE.test(id)) throw new CorpusManifestError(`sources[${i}]: invalid id "${id}"`);
    if (seen.has(id)) throw new CorpusManifestError(`duplicate source id "${id}"`);
    seen.add(id);
    const repo = str(s, 'repo', id);
    if (!REPO_RE.test(repo)) throw new CorpusManifestError(`${id}: "repo" must be an https URL`);
    const commit = str(s, 'commit', id);
    if (!SHA_RE.test(commit)) throw new CorpusManifestError(`${id}: "commit" must be a full 40-character SHA`);
    const license = str(s, 'license', id);
    const sets = s['sets'];
    if (!Array.isArray(sets) || sets.length === 0) throw new CorpusManifestError(`${id}: "sets" must be a non-empty list`);
    return {
      id,
      repo,
      commit,
      license,
      description: typeof s['description'] === 'string' ? s['description'] : '',
      sets: sets.map((set, j) => parseSet(set, `${id}.sets[${j}]`)),
    };
  });
  return { sources };
}

/** Non-cone sparse-checkout patterns: every include glob, anchored at the repo root. */
export function sparsePatterns(source: CorpusSource): string[] {
  return [...new Set(source.sets.flatMap((s) => s.include))].map((g) => `/${g}`);
}

/** Whether a repo-relative path (forward slashes) belongs to a set. */
export function matchesSet(set: CorpusSet, relPath: string): boolean {
  return (
    set.include.some((g) => new Glob(g).match(relPath)) &&
    !set.exclude.some((g) => new Glob(g).match(relPath))
  );
}

/**
 * The directory that holds a source's files: its checkout under the cache. One resolver for every
 * corpus script (run.ts, sanitize-parity.ts), so a source kept inside the repository can be added
 * in one place; `repoRoot` is what such a source would resolve against.
 */
export function sourceRoot(source: CorpusSource, cache: string, _repoRoot: string): string {
  return join(cache, 'sources', source.id);
}

/** Repo-relative paths (forward slashes) of a set's files under `root`, sorted. */
export function setFiles(root: string, set: CorpusSet): string[] {
  const found = new Set<string>();
  for (const pattern of set.include) {
    for (const rel of new Glob(pattern).scanSync({ cwd: root, onlyFiles: true, dot: false })) {
      const posix = rel.split('\\').join('/');
      if (matchesSet(set, posix)) found.add(posix);
    }
  }
  return [...found].sort();
}
