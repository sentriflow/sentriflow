// packages/core/test/no-dead-exports.test.ts
//
// The declarative rule format was never read by any product path and is gone:
// rules are JSON rules or TypeScript rules. This holds the package to that, and
// holds the rest of the repository to it too.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import * as core from '../src';

const root = join(import.meta.dir, '../../..');

// Built from parts so that this file does not hold the names it looks for.
const FORMAT_NAMES = ['Sandboxed' + 'Executor', 'Declarative' + 'Rule'];
const REMOVED_EXPORTS = [
  'Sandboxed' + 'Executor',
  'createSandboxed' + 'Executor',
  'isDeclarative' + 'Check',
  'isDeclarative' + 'Rule',
  'MAX_RULES_WITHOUT' + '_INDEX',
];

/** Directories that hold build output or installed packages, not source. */
const SKIP_DIRS = new Set(['node_modules', 'dist', 'out', 'build', '.next', '.astro', '.turbo', '.vscode-test', 'coverage']);
const TEXT_FILE = /\.(?:[cm]?[jt]sx?|json|mdx?|ya?ml)$/;

const sourceFiles = (dir: string): string[] => {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...sourceFiles(path));
    // A changelog records what was removed, by name.
    else if (TEXT_FILE.test(entry.name) && entry.name !== 'CHANGELOG.md') files.push(path);
  }
  return files;
};

describe('core exports no declarative rule format', () => {
  test('the module holds none of the removed names', () => {
    const keys = Object.keys(core);
    expect(REMOVED_EXPORTS.filter((name) => keys.includes(name))).toEqual([]);
  });

  test('no file under packages/ or scripts/ names the format', () => {
    const files = [...sourceFiles(join(root, 'packages')), ...sourceFiles(join(root, 'scripts'))];
    expect(files.length).toBeGreaterThan(100);
    const hits = files
      .map((path) => relative(root, path))
      .filter((path) => {
        const text = readFileSync(join(root, path), 'utf8');
        return FORMAT_NAMES.some((name) => text.includes(name));
      });
    expect(hits).toEqual([]);
  });
});
