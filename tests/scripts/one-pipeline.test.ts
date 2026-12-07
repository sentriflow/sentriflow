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

/**
 * Whether a source text builds part of the pipeline: it names a suppression
 * step (any mention, so an aliased import counts), it names RuleEngine and
 * calls a `.run(` (whatever the engine variable is called), or it runs an
 * engine it was handed (`engine.run(`, `state.engine.run(`).
 */
function buildsPipeline(text: string): boolean {
  if (/\b(?:applySuppressions|parseInlineDirectives)\b/.test(text)) return true;
  if (/\bengine\s*\.run\s*\(/i.test(text)) return true;
  return /\bRuleEngine\b/.test(text) && /\.run\s*\(/.test(text);
}

/** Files that still build the pipeline by hand until they move to scan(). */
const PENDING: Record<string, string> = {
  'packages/vscode/src/services/scanner.ts': 'the editor paths move to scan() in a later task',
  'packages/vscode/src/services/suppressionStore.ts': 'the editor paths move to scan() in a later task',
  'packages/vscode/src/commands/scanning.ts': 'the editor paths move to scan() in a later task',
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
    return buildsPipeline(text);
  });

  test('only scan.ts runs the engine and applies suppressions', () => {
    expect(files.length).toBeGreaterThan(50);
    expect(offenders.filter((file) => !(file in PENDING) && !(file in ON_PURPOSE))).toEqual([]);
  });

  test('every listed file still needs its place on the list', () => {
    // A file that has moved to scan(), or no longer runs the engine, leaves the list.
    const listed = [...Object.keys(PENDING), ...Object.keys(ON_PURPOSE)];
    expect(listed.filter((file) => !offenders.includes(file))).toEqual([]);
  });

  test('the guard sees the spellings a hand-built pipeline can take', () => {
    expect(buildsPipeline(readFileSync(join(root, 'packages/core/src/scan.ts'), 'utf-8'))).toBe(true);
    expect(buildsPipeline("import { applySuppressions as suppress } from '@sentriflow/core';")).toBe(true);
    expect(buildsPipeline("import { parseInlineDirectives as directives } from '@sentriflow/core';")).toBe(true);
    expect(buildsPipeline('const runner = new RuleEngine();\nrunner.run(ast, rules);')).toBe(true);
    expect(buildsPipeline('new RuleEngine({ enableTimeoutProtection: true }).run(ast, rules);')).toBe(true);
    expect(buildsPipeline('const results = state.engine.run(nodes);')).toBe(true);
    expect(buildsPipeline('const engine = new RuleEngine();\nscan(text, { rules, engine });')).toBe(false);
    expect(buildsPipeline('program.run(args);')).toBe(false);
  });
});
