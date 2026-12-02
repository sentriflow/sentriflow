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
//
// Hardening (the scanned repository may be hostile, e.g. received as an
// archive): its .git/config and .gitattributes must not make us run commands.
// Comparing with the working tree hashes stat-dirty files through the
// `filter.<name>.clean` / `.process` driver that .gitattributes names, and a
// repository's config can also name an fsmonitor, a pager, textconv and
// external diff programs, and (in a partial clone) a remote to lazy-fetch
// from. Command-line `-c` settings take precedence over every config file, so
// each git call gets:
// - for every filter the configuration defines (listed with `git config`,
//   which only reads files), empty clean/smudge/process commands and
//   required=false (git skips a filter whose command is empty);
// - core.fsmonitor=false, core.hooksPath=/dev/null, core.pager=cat and
//   protocol.allow=never (no transport, so no fetch, ssh or ext:: command);
// and the diff also gets --no-ext-diff --no-textconv --ignore-submodules=all
// (submodules would be inspected with their own, unneutralised config).
// Every filter is disabled, the user's own (Git LFS) included: a stat-dirty
// file under such a filter is then hashed raw and may be reported as changed
// when it is not, which only means scanning one file more.
// GIT_OPTIONAL_LOCKS=0 keeps git from rewriting the index, and
// GIT_NO_LAZY_FETCH=1 (git 2.44+) refuses lazy fetches. System and global
// config are the user's own and stay in effect.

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

/** `-c` settings for every git call (see the header). */
const SAFE_CONFIG = ['core.fsmonitor=false', 'core.hooksPath=/dev/null', 'core.pager=cat', 'protocol.allow=never'].flatMap(
  (setting) => ['-c', setting]
);

function gitEnv(): NodeJS.ProcessEnv {
  return { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat' };
}

function git(cwd: string, args: string[], extraConfig: readonly string[] = []): string {
  return execFileSync('git', [...SAFE_CONFIG, ...extraConfig, ...args], {
    cwd,
    env: gitEnv(),
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 256 * 1024 * 1024,
  });
}

function exitStatus(e: unknown): number | undefined {
  return typeof e === 'object' && e !== null && 'status' in e && typeof e.status === 'number' ? e.status : undefined;
}

/**
 * `-c` overrides that disable every filter driver the repository's
 * configuration defines (see the header).
 *
 * @throws ChangedFilesError when the configuration cannot be read or names a
 *         filter that cannot be overridden on the command line.
 */
function filterOverrides(top: string): string[] {
  let out: string;
  try {
    out = git(top, ['config', '-z', '--name-only', '--get-regexp', '^filter\\.']);
  } catch (e) {
    if (exitStatus(e) === 1) return []; // no filter.* keys
    throw new ChangedFilesError(`--changed-only: cannot read the git configuration: ${gitReason(e) || 'unknown error'}`);
  }
  const names = new Set<string>();
  for (const key of splitNul(out)) {
    // filter.<name>.<variable>; <name> may contain dots.
    const lastDot = key.lastIndexOf('.');
    if (!key.startsWith('filter.') || lastDot < 'filter.'.length) continue;
    const name = key.slice('filter.'.length, lastDot);
    // `-c` splits at the first '='; such a name cannot be overridden reliably.
    if (name.includes('=') || /[\r\n]/.test(name)) {
      throw new ChangedFilesError('--changed-only: the git configuration defines a filter whose name cannot be disabled');
    }
    names.add(name);
  }
  const args: string[] = [];
  for (const name of names) {
    for (const setting of ['clean=', 'smudge=', 'process=', 'required=false']) {
      args.push('-c', `filter.${name}.${setting}`);
    }
  }
  return args;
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

  const noFilters = filterOverrides(top);
  let names: string[];
  try {
    names = [
      // Base commit vs working tree: committed, staged and unstaged changes.
      ...splitNul(
        git(
          top,
          [
            'diff',
            '--name-only',
            '-z',
            '--no-renames',
            '--no-ext-diff',
            '--no-textconv',
            '--ignore-submodules=all',
            '--diff-filter=d',
            base,
            '--',
          ],
          noFilters
        )
      ),
      // Untracked files that are not ignored.
      ...splitNul(git(top, ['ls-files', '--others', '--exclude-standard', '--full-name', '-z'], noFilters)),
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
