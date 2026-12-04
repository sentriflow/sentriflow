/**
 * Static-page sitemap dates (ruling C5, Task 15 carry-over): the git date of a
 * page's source file, but never from a shallow clone, where `git log` gives
 * the tip date for every file. Then the sitemap falls back to the release date.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { fileCommitDate, isShallowRepository, pageCommitDates } from '../src/lib/page-dates.mjs';

let dir: string;
let full: string;
let shallow: string;

function git(cwd: string, args: string[], date?: string): void {
  const env: Record<string, string | undefined> = { ...process.env };
  if (date) env['GIT_AUTHOR_DATE'] = env['GIT_COMMITTER_DATE'] = `${date}T12:00:00Z`;
  const r = Bun.spawnSync(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, env, stdout: 'pipe', stderr: 'pipe' });
  if (r.exitCode !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr.toString()}`);
}

function page(root: string, file: string, text: string): void {
  const path = join(root, 'packages/site/src/pages', file);
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, text);
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'page-dates-'));
  full = join(dir, 'full');
  mkdirSync(full);
  git(full, ['init', '-q']);
  page(full, 'index.astro', 'home\n');
  page(full, 'legal/index.astro', 'legal\n');
  git(full, ['add', '-A']);
  git(full, ['commit', '-q', '-m', 'one'], '2026-01-05');
  page(full, 'index.astro', 'home, edited\n');
  git(full, ['commit', '-q', '-am', 'two'], '2026-02-07');
  shallow = join(dir, 'shallow');
  git(dir, ['clone', '-q', '--depth', '1', pathToFileURL(full).href, shallow]);
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('page commit dates', () => {
  test('a full clone gives each source file its own last-commit date', () => {
    expect(isShallowRepository(full)).toBe(false);
    const dates = pageCommitDates(join(full, 'packages/site'));
    expect(dates.get('index.astro')).toBe('2026-02-07');
    expect(dates.get('legal/index.astro')).toBe('2026-01-05');
  });

  test('a shallow clone gives no dates, so static pages carry the release date', () => {
    expect(isShallowRepository(shallow)).toBe(true);
    expect(pageCommitDates(join(shallow, 'packages/site')).size).toBe(0);
  });

  test('a directory outside git gives no dates', () => {
    const plain = join(dir, 'plain');
    mkdirSync(plain);
    expect(isShallowRepository(plain)).toBe(false);
    expect(pageCommitDates(plain).size).toBe(0);
  });
});

describe('file commit date (framework mapping files, preflight D5)', () => {
  test('a full clone gives the file its last-commit date; an unknown file none', () => {
    expect(fileCommitDate(full, 'packages/site/src/pages/index.astro')).toBe('2026-02-07');
    expect(fileCommitDate(full, 'packages/site/src/pages/legal/index.astro')).toBe('2026-01-05');
    expect(fileCommitDate(full, 'no/such/file.yaml')).toBeUndefined();
  });

  test('a shallow clone or a directory outside git gives none', () => {
    expect(fileCommitDate(shallow, 'packages/site/src/pages/index.astro')).toBeUndefined();
    const plain = join(dir, 'plain-2');
    mkdirSync(plain);
    expect(fileCommitDate(plain, 'x')).toBeUndefined();
  });
});
