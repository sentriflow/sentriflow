// packages/cli/src/changedFiles.ts
//
// --changed-only [<git-ref>] (gecko#52): the files a change touched, so PR
// pipelines scan only those.
//
// Base commit: `git merge-base <ref> HEAD`, the point the branch left <ref>
// (like `git diff <ref>...HEAD`), so commits that landed on <ref> since are
// not counted. Without a ref, <ref> is origin/HEAD (the remote's default
// branch) when it exists, otherwise HEAD.
//
// Changed files: everything that differs between the base commit and the
// working tree (committed, staged and unstaged changes), plus untracked files
// that .gitignore does not exclude. Deleted files are left out.

import { execFileSync } from 'child_process';
import { realpathSync } from 'fs';
import { join } from 'path';
import { redactPaths } from './errorText';

export class ChangedFilesError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChangedFilesError';
  }
}

export interface ChangedFiles {
  /** The ref compared against: the ref given, `origin/HEAD` or `HEAD`. */
  ref: string;
  /** True when no ref was given and origin/HEAD does not exist (HEAD was used). */
  fellBackToHead: boolean;
  /** Canonical absolute paths of changed files that exist. */
  files: Set<string>;
}

function isErrnoException(e: unknown): e is NodeJS.ErrnoException {
  return e instanceof Error && typeof (e as NodeJS.ErrnoException).code === 'string';
}

/** First line of git's stderr, with absolute paths reduced to file names. */
function gitReason(e: unknown): string {
  const stderr =
    typeof e === 'object' && e !== null && 'stderr' in e ? String((e as { stderr: unknown }).stderr) : '';
  const line = stderr.split(/\r?\n/).find((l) => l.trim().length > 0) ?? '';
  return redactPaths(line.trim());
}

function git(cwd: string, args: string[]): string {
  // core.fsmonitor=false: never start a monitor command from the repository's config.
  return execFileSync('git', ['-c', 'core.fsmonitor=false', ...args], {
    cwd,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 256 * 1024 * 1024,
  });
}

function tryGit(cwd: string, args: string[]): string | undefined {
  try {
    return git(cwd, args);
  } catch {
    return undefined;
  }
}

function splitNul(out: string): string[] {
  return out.split('\0').filter((s) => s.length > 0);
}

/**
 * Lists the files changed relative to `ref` in the repository containing `cwd`.
 *
 * @param ref - A git ref (branch, tag, commit); undefined for the default.
 * @throws ChangedFilesError when git is missing, `cwd` is not in a git
 *         repository, the ref is unknown, or the history between the ref and
 *         HEAD is not available (a shallow clone).
 */
export function getChangedFiles(cwd: string, ref?: string): ChangedFiles {
  let top: string;
  try {
    top = git(cwd, ['rev-parse', '--show-toplevel']).trim();
  } catch (e) {
    if (isErrnoException(e) && e.code === 'ENOENT') {
      throw new ChangedFilesError('--changed-only needs git, which was not found on PATH');
    }
    const reason = gitReason(e);
    throw new ChangedFilesError(
      `--changed-only needs a git repository; the scanned directory is not in one${reason ? ` (${reason})` : ''}`
    );
  }

  if (tryGit(top, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']) === undefined) {
    throw new ChangedFilesError('--changed-only: the repository has no commits yet');
  }

  let target: string;
  let fellBackToHead = false;
  if (ref !== undefined) {
    // A ref starting with '-' would be read as an option.
    if (ref.length === 0 || ref.startsWith('-')) {
      throw new ChangedFilesError(`--changed-only: invalid git ref '${ref}'`);
    }
    target = ref;
  } else if (tryGit(top, ['rev-parse', '--verify', '--quiet', 'origin/HEAD^{commit}']) !== undefined) {
    target = 'origin/HEAD';
  } else {
    target = 'HEAD';
    fellBackToHead = true;
  }

  const targetCommit = tryGit(top, ['rev-parse', '--verify', '--quiet', `${target}^{commit}`])?.trim();
  if (!targetCommit) {
    throw new ChangedFilesError(
      `--changed-only: unknown git ref '${target}' (in CI, fetch it first, e.g. actions/checkout with fetch-depth: 0)`
    );
  }

  const base = tryGit(top, ['merge-base', targetCommit, 'HEAD'])?.trim();
  if (!base) {
    throw new ChangedFilesError(
      `--changed-only: no common history between '${target}' and HEAD ` +
        '(a shallow clone? fetch more history, e.g. actions/checkout with fetch-depth: 0)'
    );
  }

  let names: string[];
  try {
    names = [
      // Base commit vs working tree: committed, staged and unstaged changes.
      ...splitNul(git(top, ['diff', '--name-only', '-z', '--no-renames', '--diff-filter=d', base, '--'])),
      // Untracked files that are not ignored.
      ...splitNul(git(top, ['ls-files', '--others', '--exclude-standard', '--full-name', '-z'])),
    ];
  } catch (e) {
    throw new ChangedFilesError(`--changed-only: git failed: ${gitReason(e) || 'unknown error'}`);
  }

  const files = new Set<string>();
  for (const name of names) {
    try {
      files.add(realpathSync(join(top, name)));
    } catch {
      // Gone from the working tree (deleted but not staged): nothing to scan.
    }
  }
  return { ref: target, fellBackToHead, files };
}

/** Keeps the canonical paths that are in `changed`, in their original order. */
export function filterToChanged(paths: readonly string[], changed: ReadonlySet<string>): string[] {
  return paths.filter((p) => changed.has(p));
}
