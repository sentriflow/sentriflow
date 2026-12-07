// packages/vscode/test/suppression-symlinks.test.ts
//
// The extension names and matches suppression-file paths after symbolic links
// are resolved, as the CLI does (its counts for the same layouts are in
// packages/cli/test/suppressions-symlinks.e2e.test.ts): an entry names a
// file's real location, and an entry naming a link does not apply. Also the
// reason check the editor applies before writing an entry.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { applySuppressions, formatSuppressionFile } from '@sentriflow/core';
import type { RuleResult, SuppressionFileEntry } from '@sentriflow/core';
import {
  canonicalPath,
  coveredByWrites,
  planPathSuppressions,
  reasonProblem,
  relativeToSuppressionFile,
  rulesWithFindings,
  suppressionFileValue,
  suppressionPattern,
} from '../src/services/suppressionHelpers';
import { SuppressionFileStore } from '../src/services/suppressionStore';

const SFILE = '.sentriflow-suppressions.json';
const CONFIG = 'hostname r1\nenable password cisco\n';
const NOW = (): Date => new Date(Date.UTC(2026, 5, 1));

function fail(): RuleResult {
  return { passed: false, message: 'x', ruleId: 'NET-AAA-003', nodeId: 'n', level: 'error', loc: { startLine: 1, endLine: 1 } };
}

// Creating symbolic links needs a privilege on Windows.
describe.skipIf(process.platform === 'win32')('suppression paths through symbolic links', () => {
  // the temporary folder itself can be reached through a link (macOS /var)
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), 'sf-suppress-links-')));
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));

  let caseNo = 0;
  /** A fresh folder with config files and links (`'->target'`). */
  function layout(files: Record<string, string>): string {
    const dir = join(tmp, `case-${++caseNo}`);
    for (const [rel, text] of Object.entries(files)) {
      const p = join(dir, rel);
      mkdirSync(join(p, '..'), { recursive: true });
      if (text.startsWith('->')) symlinkSync(text.slice(2), p);
      else writeFileSync(p, text);
    }
    return dir;
  }

  /** How many of `files` (relative to `dir`) a suppression file holding `entries` suppresses. */
  function suppressedCount(dir: string, entries: SuppressionFileEntry[], files: string[], sf = join(dir, SFILE)): number {
    writeFileSync(sf, formatSuppressionFile(entries));
    const store = new SuppressionFileStore(undefined, NOW);
    let n = 0;
    for (const f of files) {
      const { file, filePath } = store.scanOptions({ absPath: join(dir, f), suppressionFile: sf });
      n += applySuppressions([fail()], { file, filePath, sourceText: CONFIG }).suppressed.length;
    }
    return n;
  }

  const all = (file: string): SuppressionFileEntry[] => [{ ruleId: '*', file, reason: 'lab' }];

  test('(a) a folder link lab -> prod: entries name prod, and an entry naming lab does not apply', () => {
    const dir = layout({ 'prod/r.cfg': CONFIG, lab: '->prod' });
    const sf = join(dir, SFILE);
    expect(relativeToSuppressionFile(canonicalPath(sf), canonicalPath(join(dir, 'lab', 'r.cfg')))).toBe('prod/r.cfg');
    expect(suppressionFileValue(canonicalPath(sf), canonicalPath(join(dir, 'lab', 'r.cfg')))).toBe('prod/r.cfg');
    // Suppress... on the folder lab writes prod/**
    const plan = planPathSuppressions([{ absPath: join(dir, 'lab'), isDirectory: true }], [dir], (r) => join(r, SFILE));
    expect(plan).toEqual({ writes: [{ suppressionFile: sf, root: dir, file: 'prod/**' }], refused: [] });
    expect(suppressionPattern(canonicalPath(dir), { absPath: canonicalPath(join(dir, 'lab')), isDirectory: true })).toBe('prod/**');
    expect(coveredByWrites(join(dir, 'lab', 'r.cfg'), plan.writes, [dir])).toBe(true);
    // the file reached both ways, as a recursive CLI scan reaches it
    const files = ['lab/r.cfg', 'prod/r.cfg'];
    expect(suppressedCount(dir, all('prod/**'), files)).toBe(2);
    expect(suppressedCount(dir, all('lab/**'), files)).toBe(0);
    expect(coveredByWrites(join(dir, 'lab', 'r.cfg'), [{ suppressionFile: sf, root: dir, file: 'lab/**' }], [dir])).toBe(false);
    // the pick list counts findings of the file shown by either path
    const shown = [
      { absPath: join(dir, 'prod', 'r.cfg'), ruleIds: ['NET-AAA-003'] },
      { absPath: join(dir, 'lab', 'r.cfg'), ruleIds: ['NET-AAA-003'] },
      { absPath: join(dir, 'other.cfg'), ruleIds: ['NET-AAA-003'] },
    ];
    expect(rulesWithFindings(shown, [{ absPath: join(dir, 'lab'), isDirectory: true }])).toEqual([{ ruleId: 'NET-AAA-003', findings: 2 }]);
    expect(rulesWithFindings(shown, [{ absPath: join(dir, 'lab', 'r.cfg'), isDirectory: false }])).toEqual([{ ruleId: 'NET-AAA-003', findings: 2 }]);
  });

  test('(b) a file link keep/link.cfg -> ../arch/x.cfg: an arch/** entry suppresses it, a keep/** entry does not', () => {
    const dir = layout({ 'arch/x.cfg': CONFIG, 'keep/link.cfg': '->../arch/x.cfg' });
    const sf = join(dir, SFILE);
    expect(relativeToSuppressionFile(canonicalPath(sf), canonicalPath(join(dir, 'keep', 'link.cfg')))).toBe('arch/x.cfg');
    const files = ['keep/link.cfg', 'arch/x.cfg'];
    expect(suppressedCount(dir, all('arch/**'), files)).toBe(2);
    expect(suppressedCount(dir, all('keep/**'), files)).toBe(0);
    expect(suppressedCount(dir, all('keep/link.cfg'), files)).toBe(0);
  });

  test('(c) the workspace opened through a link ws-link -> ws: paths are relative to ws', () => {
    const dir = layout({ 'ws/r.cfg': CONFIG, 'ws-link': '->ws' });
    const link = join(dir, 'ws-link');
    const sf = join(link, SFILE);
    // before the suppression file exists (the first suppression creates it)
    expect(relativeToSuppressionFile(canonicalPath(sf), canonicalPath(join(link, 'r.cfg')))).toBe('r.cfg');
    expect(suppressionFileValue(canonicalPath(sf), canonicalPath(join(link, 'r.cfg')))).toBe('r.cfg');
    expect(canonicalPath(sf)).toBe(join(dir, 'ws', SFILE));
    // and once it does
    expect(suppressedCount(link, all('r.cfg'), ['r.cfg'], sf)).toBe(1);
    expect(relativeToSuppressionFile(canonicalPath(sf), canonicalPath(join(link, 'r.cfg')))).toBe('r.cfg');
    const plan = planPathSuppressions([{ absPath: join(link, 'r.cfg'), isDirectory: false }], [link], (r) => join(r, SFILE));
    expect(plan.writes.map((w) => w.file)).toEqual(['r.cfg']);
  });

  test('a link that leaves the workspace folder is refused and never matched', () => {
    const dir = layout({ 'outside/r.cfg': CONFIG, 'ws/a.cfg': CONFIG, 'ws/out': '->../outside' });
    const ws = join(dir, 'ws');
    const sf = join(ws, SFILE);
    expect(relativeToSuppressionFile(canonicalPath(sf), canonicalPath(join(ws, 'out', 'r.cfg')))).toBeUndefined();
    const plan = planPathSuppressions(
      [
        { absPath: join(ws, 'out'), isDirectory: true },
        { absPath: join(ws, 'out', 'r.cfg'), isDirectory: false },
      ],
      [ws],
      (r) => join(r, SFILE)
    );
    expect(plan).toEqual({ writes: [], refused: [join(ws, 'out'), join(ws, 'out', 'r.cfg')] });
    // neither the link name nor a pattern for everything reaches the real file outside
    expect(suppressedCount(ws, [...all('out/**'), ...all('**')], ['out/r.cfg'])).toBe(0);
    expect(coveredByWrites(join(ws, 'out', 'r.cfg'), [{ suppressionFile: sf, root: ws, file: '**' }], [ws])).toBe(false);
  });

  test('a dangling link falls back to the resolved path', () => {
    const dir = layout({ 'keep/gone.cfg': '->../nowhere.cfg' });
    const p = join(dir, 'keep', 'gone.cfg');
    expect(canonicalPath(p)).toBe(resolve(p));
    expect(relativeToSuppressionFile(canonicalPath(join(dir, SFILE)), canonicalPath(p))).toBe('keep/gone.cfg');
  });

  test('canonicalPath: the real path, else the resolved path', () => {
    const real = (p: string): string => (p === resolve('/w/lab') ? resolve('/w/prod') : p);
    expect(canonicalPath('/w/lab', real)).toBe(resolve('/w/prod'));
    const throws = (): string => {
      throw new Error('ENOENT');
    };
    expect(canonicalPath('/w/x/../y.cfg', throws)).toBe(resolve('/w/y.cfg'));
  });
});

describe('a suppression reason needs a letter or digit, as the suppression file requires', () => {
  test('blank, invisible or punctuation-only reasons are refused; any letter or digit is enough', () => {
    expect(reasonProblem('')).toBe('A reason is required');
    expect(reasonProblem('   ')).toBe('A reason is required');
    for (const reason of ['\u200b', '\u2060', '\u00ad', '--', ' . ']) {
      expect({ reason, problem: reasonProblem(reason) }).toEqual({ reason, problem: 'A reason needs a letter or digit' });
    }
    for (const reason of ['ok', '1', 'Lab: \u043e\u043a']) expect(reasonProblem(reason)).toBeUndefined();
  });
});
