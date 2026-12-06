// packages/cli/test/suppressions-symlinks.e2e.test.ts
//
// The CLI matches suppression-file entries against real paths, after symbolic
// links are resolved. The VS Code extension gives the same counts for the same
// layouts (packages/vscode/test/suppression-symlinks.test.ts).

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');

// Fails NET-AAA-003 on line 2 (`no ip source-route` keeps NET-SVC-002 quiet).
const CONFIG = 'hostname r1\nenable password cisco\nno ip source-route\n';

interface Summary {
  filesScanned: number;
  failures: number;
  suppressed: number;
}

function run(cwd: string, args: string[]): { code: number; summary: Summary } {
  const p = Bun.spawnSync(['bun', entry, ...args, '-f', 'json'], { cwd, stdout: 'pipe', stderr: 'pipe' });
  const out = JSON.parse(p.stdout.toString()) as { summary: Summary };
  return { code: p.exitCode ?? -1, summary: out.summary };
}

const all = (file: string): Array<Record<string, string>> => [{ ruleId: '*', file, reason: 'lab' }];

// Creating symbolic links needs a privilege on Windows.
describe.skipIf(process.platform === 'win32')('suppression paths through symbolic links (CLI)', () => {
  // the temporary folder itself can be reached through a link (macOS /var)
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), 'suppress-links-')));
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

  /** The suppressed count of `sentriflow -D . -R` in `cwd` with a suppression file in `sfDir`. */
  function suppressedCount(cwd: string, entries: unknown[], sfDir = cwd): number {
    writeFileSync(join(sfDir, '.sentriflow-suppressions.json'), JSON.stringify({ version: 1, suppressions: entries }));
    return run(cwd, ['-D', '.', '-R']).summary.suppressed;
  }

  test('(a) a folder link lab -> prod: prod/** applies, lab/** does not', () => {
    const dir = layout({ 'prod/r.cfg': CONFIG, lab: '->prod' });
    // the recursive scan reaches the file twice, through lab and through prod
    expect(suppressedCount(dir, all('prod/**'))).toBe(2);
    expect(suppressedCount(dir, all('lab/**'))).toBe(0);
  });

  test('(b) a file link keep/link.cfg -> ../arch/x.cfg: arch/** applies, keep/** does not', () => {
    const dir = layout({ 'arch/x.cfg': CONFIG, 'keep/link.cfg': '->../arch/x.cfg' });
    expect(suppressedCount(dir, all('arch/**'))).toBe(2);
    expect(suppressedCount(dir, all('keep/**'))).toBe(0);
    expect(suppressedCount(dir, all('keep/link.cfg'))).toBe(0);
  });

  test('(c) run from a linked folder ws-link -> ws: paths are relative to ws', () => {
    const dir = layout({ 'ws/r.cfg': CONFIG, 'ws-link': '->ws' });
    expect(suppressedCount(join(dir, 'ws-link'), all('r.cfg'))).toBe(1);
  });

  test('a link that leaves the folder: the real file is outside, so no entry applies', () => {
    const dir = layout({ 'outside/r.cfg': CONFIG, 'ws/a.cfg': CONFIG, 'ws/out': '->../outside' });
    const ws = join(dir, 'ws');
    writeFileSync(
      join(ws, '.sentriflow-suppressions.json'),
      JSON.stringify({ version: 1, suppressions: [...all('out/**'), ...all('**')] })
    );
    // a recursive scan does not follow the link out of the folder; name the file
    const p = Bun.spawnSync(['bun', entry, '--allow-external', 'out/r.cfg', '-f', 'json'], { cwd: ws, stdout: 'pipe', stderr: 'pipe' });
    const out = JSON.parse(p.stdout.toString()) as { results: { passed: boolean; ruleId: string }[]; suppressed: unknown[] };
    expect(out.suppressed).toEqual([]);
    expect(out.results.filter((x) => !x.passed).map((x) => x.ruleId)).toContain('NET-AAA-003');
    expect(p.exitCode).toBe(1);
  });
});
