// packages/cli/test/changed-files.test.ts
//
// --changed-only [<git-ref>] (gecko#52): changed-file selection in temporary
// git repositories, and the CLI behaviour around it.

import { afterAll, describe, expect, test } from 'bun:test';
import { execFileSync } from 'child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { ChangedFilesError, filterToChanged, getChangedFiles } from '../src/changedFiles';

const entry = resolve(import.meta.dir, '../index.ts');
const root = realpathSync(mkdtempSync(join(tmpdir(), 'changed-')));

afterAll(() => rmSync(root, { recursive: true, force: true }));

// Isolated from the user's git configuration (signing, default branch, hooks).
const emptyGitConfig = join(root, 'gitconfig');
writeFileSync(emptyGitConfig, '');
const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: emptyGitConfig,
  GIT_AUTHOR_NAME: 'test',
  GIT_AUTHOR_EMAIL: 'test@example.invalid',
  GIT_COMMITTER_NAME: 'test',
  GIT_COMMITTER_EMAIL: 'test@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
};

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function write(dir: string, rel: string, text: string): void {
  const p = join(dir, rel);
  mkdirSync(resolve(p, '..'), { recursive: true });
  writeFileSync(p, text);
}

const IOS = (name: string) => `hostname ${name}\nenable password cisco\n`;

/** A repository on branch main with three committed configs and an ignored file. */
function makeRepo(name: string): string {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  git(dir, 'init', '-q', '-b', 'main');
  write(dir, 'cfg/a.cfg', IOS('a'));
  write(dir, 'cfg/b.cfg', IOS('b'));
  write(dir, 'cfg/c.cfg', IOS('c'));
  write(dir, '.gitignore', 'ignored/\n');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', 'init');
  write(dir, 'ignored/x.cfg', IOS('x'));
  return dir;
}

function rel(dir: string, files: Set<string>): string[] {
  return [...files].map((f) => f.slice(dir.length + 1).replace(/\\/g, '/')).sort();
}

describe('getChangedFiles', () => {
  test('outside a git repository', () => {
    const dir = join(root, 'plain');
    mkdirSync(dir, { recursive: true });
    expect(() => getChangedFiles(dir)).toThrow(ChangedFilesError);
    expect(() => getChangedFiles(dir)).toThrow('--changed-only needs a git repository');
  });

  test('unknown and invalid refs', () => {
    const dir = makeRepo('badref');
    expect(() => getChangedFiles(dir, 'no-such-branch')).toThrow(
      "--changed-only: unknown git ref 'no-such-branch'"
    );
    expect(() => getChangedFiles(dir, '--output=/tmp/x')).toThrow(
      "--changed-only: invalid git ref '--output=/tmp/x'"
    );
  });

  test('without a ref or origin/HEAD: uncommitted and untracked changes only', () => {
    const dir = makeRepo('uncommitted');
    write(dir, 'cfg/a.cfg', IOS('a2')); // modified, unstaged
    write(dir, 'cfg/new staged.cfg', IOS('n')); // added, staged (name with a space)
    git(dir, 'add', 'cfg/new staged.cfg');
    write(dir, 'cfg/untracked-é.cfg', IOS('u')); // untracked, non-ASCII name
    rmSync(join(dir, 'cfg/b.cfg')); // deleted: nothing to scan
    const changed = getChangedFiles(dir);
    expect(changed.ref).toBe('HEAD');
    expect(changed.fellBackToHead).toBe(true);
    expect(rel(dir, changed.files)).toEqual(['cfg/a.cfg', 'cfg/new staged.cfg', 'cfg/untracked-é.cfg']);
  });

  test('a ref compares from the merge base, so changes on the ref are not counted', () => {
    const dir = makeRepo('branch');
    git(dir, 'checkout', '-q', '-b', 'feature');
    write(dir, 'cfg/a.cfg', IOS('feature'));
    git(dir, 'commit', '-q', '-am', 'feature change');
    renameSync(join(dir, 'cfg/c.cfg'), join(dir, 'cfg/renamed.cfg'));
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'rename');
    git(dir, 'checkout', '-q', 'main');
    write(dir, 'cfg/b.cfg', IOS('main moved on'));
    git(dir, 'commit', '-q', '-am', 'main change');
    git(dir, 'checkout', '-q', 'feature');
    write(dir, 'notes.txt', 'wip\n'); // untracked

    const changed = getChangedFiles(dir, 'main');
    expect(changed.ref).toBe('main');
    expect(changed.fellBackToHead).toBe(false);
    expect(rel(dir, changed.files)).toEqual(['cfg/a.cfg', 'cfg/renamed.cfg', 'notes.txt']);
  });

  test('a subdirectory of the repository works and paths are canonical', () => {
    const dir = makeRepo('subdir');
    write(dir, 'cfg/a.cfg', IOS('a2'));
    const changed = getChangedFiles(join(dir, 'cfg'), 'HEAD');
    expect([...changed.files]).toEqual([realpathSync(join(dir, 'cfg/a.cfg'))]);
  });

  test('without a ref, origin/HEAD is used when it exists', () => {
    const upstream = makeRepo('upstream');
    const clone = join(root, 'clone');
    git(root, 'clone', '-q', upstream, clone);
    git(clone, 'checkout', '-q', '-b', 'topic');
    write(clone, 'cfg/b.cfg', IOS('topic'));
    git(clone, 'commit', '-q', '-am', 'topic change');
    const changed = getChangedFiles(clone);
    expect(changed.ref).toBe('origin/HEAD');
    expect(changed.fellBackToHead).toBe(false);
    expect(rel(clone, changed.files)).toEqual(['cfg/b.cfg']);
  });

  test('a shallow clone without the merge base names fetch-depth', () => {
    const upstream = makeRepo('shallow-up');
    git(upstream, 'checkout', '-q', '-b', 'feature');
    write(upstream, 'cfg/a.cfg', IOS('f1'));
    git(upstream, 'commit', '-q', '-am', 'f1');
    write(upstream, 'cfg/a.cfg', IOS('f2'));
    git(upstream, 'commit', '-q', '-am', 'f2');
    git(upstream, 'checkout', '-q', 'main');
    write(upstream, 'cfg/b.cfg', IOS('m1'));
    git(upstream, 'commit', '-q', '-am', 'm1');
    const shallow = join(root, 'shallow');
    git(root, 'clone', '-q', '--depth', '1', '--branch', 'feature', `file://${upstream}`, shallow);
    git(shallow, 'fetch', '-q', '--depth', '1', 'origin', 'main:refs/remotes/origin/main');
    expect(() => getChangedFiles(shallow, 'origin/main')).toThrow('fetch-depth: 0');
  });

  test("never runs commands from the repository's git config (filters, textconv, external diff)", () => {
    const dir = makeRepo('hostile');
    write(dir, '.gitattributes', '*.cfg filter=evil diff=evil\n*.txt filter=proc\n*.ini filter=dotted.name\n');
    write(dir, 'notes.txt', 'n\n');
    write(dir, 'x.ini', 'i\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'attributes');
    // Configured after the commits, so setting the repository up ran none of it.
    const marker = join(root, 'hostile-PWNED');
    // Double-quoted: an unquoted ';' starts a comment in git config.
    const touch = `"sh -c 'touch ${marker}; cat'"`;
    writeFileSync(
      join(dir, '.git/config'),
      [
        '[core]',
        `\tfsmonitor = ${touch}`,
        `\tpager = ${touch}`,
        '[filter "evil"]',
        `\tclean = ${touch}`,
        `\tsmudge = ${touch}`,
        '\trequired = true',
        '[filter "proc"]',
        `\tprocess = ${touch}`,
        '[filter "dotted.name"]',
        `\tclean = ${touch}`,
        '[diff "evil"]',
        `\ttextconv = ${touch}`,
        `\tcommand = ${touch}`,
        '[diff]',
        `\texternal = ${touch}`,
        '',
      ].join('\n'),
      { flag: 'a' }
    );
    write(dir, 'cfg/a.cfg', IOS('a2')); // modified
    write(dir, 'cfg/b.cfg', IOS('b')); // rewritten with the same content: stat-dirty only
    write(dir, 'notes.txt', 'n2\n'); // modified, process filter
    write(dir, 'x.ini', 'i2\n'); // modified, filter name with a dot

    const changed = getChangedFiles(dir);
    expect(rel(dir, changed.files)).toEqual(['cfg/a.cfg', 'notes.txt', 'x.ini']);
    expect(existsSync(marker)).toBe(false);
  });
});

describe('filterToChanged', () => {
  test('keeps changed paths in input order', () => {
    expect(filterToChanged(['/r/c', '/r/a', '/r/b'], new Set(['/r/b', '/r/c', '/r/z']))).toEqual([
      '/r/c',
      '/r/b',
    ]);
  });
});

describe('sentriflow --changed-only', () => {
  function run(cwd: string, args: string[]) {
    const p = Bun.spawnSync(['bun', entry, ...args], {
      cwd,
      stdout: 'pipe',
      stderr: 'pipe',
      env: { ...process.env, SENTRIFLOW_PLUGINS: '' },
    });
    return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
  }

  const dir = makeRepo('cli');
  git(dir, 'checkout', '-q', '-b', 'feature');
  write(dir, 'cfg/a.cfg', IOS('changed'));
  write(dir, 'cfg/readme.md', 'not a config extension\n');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', 'change a');
  const base = ['-D', '.', '-R', '--no-config', '-v', 'cisco-ios', '-f', 'json'];

  test('scans only changed files that the directory scan selects', () => {
    const r = run(dir, [...base, '--changed-only', 'main']);
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(out.summary.filesScanned).toBe(1);
    expect(out.files[0].file).toBe(realpathSync(join(dir, 'cfg/a.cfg')));
  });

  test('excludes still apply', () => {
    const r = run(dir, [...base, '--changed-only', 'main', '--exclude', 'cfg/a.cfg']);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout).summary.filesScanned).toBe(0);
  });

  test('no changed configs: empty result, exit 0, valid SARIF', () => {
    const r = run(dir, ['-D', '.', '-R', '--no-config', '-f', 'sarif', '--changed-only', 'HEAD']);
    expect(r.code).toBe(0);
    expect(r.stderr).toContain('No changed configuration files to scan (compared with HEAD).');
    const sarif = JSON.parse(r.stdout);
    expect(sarif.runs[0].results).toEqual([]);
  });

  test('without a ref and without origin/HEAD: a notice says only uncommitted files count', () => {
    const r = run(dir, [...base, '--changed-only']);
    expect(r.code).toBe(0);
    expect(r.stderr).toContain('Note: --changed-only: origin/HEAD does not exist');
  });

  test('unknown ref exits 2', () => {
    const r = run(dir, [...base, '--changed-only', 'nope']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Error: --changed-only: unknown git ref 'nope'");
    expect(r.stdout).toBe('');
  });

  test('outside a git repository exits 2', () => {
    const plain = join(root, 'plain-cli');
    write(plain, 'r.cfg', IOS('r'));
    const r = run(plain, [...base, '--changed-only']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Error: --changed-only needs a git repository');
  });

  test('file arguments are rejected (exit 2)', () => {
    const r = run(dir, ['cfg/a.cfg', '--no-config', '--changed-only', 'main']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--changed-only works with --directory');
  });
});
