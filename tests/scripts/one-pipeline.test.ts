// tests/scripts/one-pipeline.test.ts
//
// One pipeline: scan() in packages/core/src/scan.ts runs the engine and
// applies suppressions for every product path. Outside it, product code
// under packages/cli, packages/vscode/src and scripts/ builds no pipeline by
// hand, except the files below, each with its reason: files pending a move
// to scan(), and files that run the engine or single rules on purpose. Tests
// may build the pipeline on purpose to check it, so test files are not read.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dir, '..', '..');
const SCANNED = ['packages/cli', 'packages/vscode/src', 'scripts'];
const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'out', 'test', 'tests']);
const PATTERNS = ['.run(nodes', 'engine.run(', 'RuleEngine().run(', 'applySuppressions(', 'parseInlineDirectives('];

/** Files that still build the pipeline by hand until they move to scan(). */
const PENDING: Record<string, string> = {
  'packages/vscode/src/services/scanner.ts': 'the editor paths move to scan() in a later task',
  'packages/vscode/src/services/suppressionStore.ts': 'the editor paths move to scan() in a later task',
  'packages/vscode/src/commands/scanning.ts': 'the editor paths move to scan() in a later task',
  'scripts/browser-entry.ts': 'the playground moves to scan() in the next task',
  'scripts/corpus/analyze.ts': 'moves to scan() in the next task',
  'scripts/corpus/sanitize-parity.ts': 'moves to scan() in the next task',
  'scripts/site-data/home.ts': 'moves to scan() in the next task',
  'scripts/site-data/samples.ts': 'moves to scan() in the next task',
};

/** Files that run the engine or single rules on purpose. */
const ON_PURPOSE: Record<string, string> = {
  'scripts/site-data/fingerprints.ts': 'runs single rules on purpose to record their behaviour',
  'scripts/corpus/full-results.ts': 'compares the hand-built engine run with scan() on purpose (--via)',
  'scripts/corpus/rule-calls.ts': 'counts the calls of single rules on purpose',
  'scripts/corpus/bench.ts': 'measures the engine alone on purpose',
};

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
    const path = `${dir}/${entry.name}`;
    if (entry.isDirectory()) {
      if (!SKIPPED_DIRS.has(entry.name)) out.push(...sourceFiles(path));
    } else if (/\.(?:ts|tsx|mts|js|mjs)$/.test(entry.name) && !/\.test\.[a-z]+$/.test(entry.name)) {
      out.push(path);
    }
  }
  return out;
}

describe('one pipeline', () => {
  const files = SCANNED.flatMap(sourceFiles);
  const offenders = files.filter((file) => {
    const text = readFileSync(join(root, file), 'utf-8');
    return PATTERNS.some((p) => text.includes(p));
  });

  test('only scan.ts runs the engine and applies suppressions', () => {
    expect(files.length).toBeGreaterThan(50);
    expect(offenders.filter((file) => !(file in PENDING) && !(file in ON_PURPOSE))).toEqual([]);
  });

  test('every pending file still needs its place on the list', () => {
    // A file that has moved to scan() leaves the list.
    expect(Object.keys(PENDING).filter((file) => !offenders.includes(file))).toEqual([]);
  });

  test('scan.ts holds the pipeline', () => {
    const scan = readFileSync(join(root, 'packages/core/src/scan.ts'), 'utf-8');
    for (const p of ['engine.run(', 'applySuppressions(', 'parseInlineDirectives(']) {
      expect(scan).toContain(p);
    }
  });
});
