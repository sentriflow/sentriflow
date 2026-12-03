/**
 * Corpus manifest (scripts/corpus/corpus.json): public git repositories pinned
 * to a commit, and the path globs inside each one that hold configurations of
 * a known vendor. See gecko#43. A source may instead be a folder of this
 * repository (`path`, repo-relative): the community configs accepted from the
 * share-config issue form (gecko#60), which are never fetched.
 */

import { Glob } from 'bun';
import { existsSync, lstatSync } from 'fs';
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

interface SourceFields {
  id: string;
  license: string;
  description: string;
  sets: CorpusSet[];
}

/** A public git repository pinned to a commit, fetched into the cache. */
export type RepoSource = SourceFields & { repo: string; commit: string };

/** A folder of this repository, read in place: repo-relative, with no `..` segment. */
export type PathSource = SourceFields & { path: string };

/** A source has either `repo` and `commit`, or `path`; never both. */
export type CorpusSource = RepoSource | PathSource;

export const isPathSource = (source: CorpusSource): source is PathSource => 'path' in source;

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

/** A repo-relative folder: forward slashes, no leading `/`, no `.`/`..` or empty segment, no drive or scheme. */
const isRepoRelative = (path: string): boolean =>
  !path.includes('\\') && !path.includes(':') && path.split('/').every((part) => part !== '' && part !== '.' && part !== '..');

/** Where a source's files are: `repo` and `commit`, or `path`. */
const parseWhere = (s: Record<string, unknown>, id: string): { repo: string; commit: string } | { path: string } => {
  const hasPath = 'path' in s;
  const hasGit = 'repo' in s || 'commit' in s;
  if (hasPath && hasGit) throw new CorpusManifestError(`${id}: a source has either "path" or "repo" and "commit", not both`);
  if (hasPath) {
    const path = s['path'];
    if (typeof path !== 'string' || path.trim() === '' || !isRepoRelative(path)) {
      throw new CorpusManifestError(`${id}: "path" must be a repo-relative folder with no ".." segment`);
    }
    return { path };
  }
  if (!hasGit) throw new CorpusManifestError(`${id}: a source needs "repo" and "commit", or "path"`);
  const repo = str(s, 'repo', id);
  if (!REPO_RE.test(repo)) throw new CorpusManifestError(`${id}: "repo" must be an https URL`);
  const commit = str(s, 'commit', id);
  if (!SHA_RE.test(commit)) throw new CorpusManifestError(`${id}: "commit" must be a full 40-character SHA`);
  return { repo, commit };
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
    const where = parseWhere(s, id);
    const license = str(s, 'license', id);
    const sets = s['sets'];
    if (!Array.isArray(sets) || sets.length === 0) throw new CorpusManifestError(`${id}: "sets" must be a non-empty list`);
    return {
      id,
      ...where,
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
 * The directory that holds a source's files: its checkout under the cache, or, for a `path`
 * source, that folder of the repository at `repoRoot`. One resolver for every corpus script
 * (run.ts, sanitize-parity.ts).
 */
export function sourceRoot(source: CorpusSource, cache: string, repoRoot: string): string {
  if (!isPathSource(source)) return join(cache, 'sources', source.id);
  if (crossesSymlink(repoRoot, source.path)) {
    throw new CorpusManifestError(`${source.id}: "path" crosses a symbolic link, which could lead out of the repository`);
  }
  return join(repoRoot, ...source.path.split('/'));
}

/** Whether a segment of `rel` (forward slashes) below `base` is a symbolic link; stops at the first missing one. */
function crossesSymlink(base: string, rel: string): boolean {
  let at = base;
  for (const part of rel.split('/')) {
    at = join(at, part);
    if (!existsSync(at) && !isLink(at)) return false;
    if (isLink(at)) return true;
  }
  return false;
}

const isLink = (path: string): boolean => {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
};

/**
 * A set's files under a source's root (setFiles). For a `path` source, a file reached through a
 * symbolic link (the file itself or a folder on its way) is left out, so a link cannot bring a file
 * from outside the repository folder into the corpus.
 */
export function sourceFiles(source: CorpusSource, root: string, set: CorpusSet): string[] {
  const files = setFiles(root, set);
  return isPathSource(source) ? files.filter((rel) => !crossesSymlink(root, rel)) : files;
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
