// packages/cli/test/scan-paths.e2e.test.ts
//
// Every scan path of the CLI (stdin, one file, several files, and several
// files in worker threads) calls the same pipeline, so the same text gives
// the same findings whichever path scans it.

import { afterAll, describe, expect, test } from 'bun:test';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const fixtures = resolve(import.meta.dir, '../../core/test/fixtures');
const dir = mkdtempSync(join(tmpdir(), 'scan-paths-'));

afterAll(() => rmSync(dir, { recursive: true, force: true }));

copyFileSync(join(fixtures, 'cisco-ios', 'security-hardening.txt'), join(dir, 'ios.txt'));
copyFileSync(join(fixtures, 'juniper-junos', 'bgp-config.txt'), join(dir, 'junos.txt'));
// An inline suppression, so the suppressed list is compared too
writeFileSync(
  join(dir, 'r1.cfg'),
  'hostname r1\n! sentriflow-disable-next-line NET-AAA-003 -- lab only\nenable password cisco\nsnmp-server community Xy7-monitoring RO\n'
);
const names = ['ios.txt', 'junos.txt', 'r1.cfg'];

interface FileOut {
  results: unknown[];
  suppressed?: unknown[];
}

function cli(args: string[], stdin?: string): string {
  const p = Bun.spawnSync(['bun', entry, ...args, '--no-config', '-f', 'json'], {
    cwd: dir,
    stdin: stdin === undefined ? 'ignore' : Buffer.from(stdin),
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' },
  });
  return p.stdout.toString();
}

const findings = (f: FileOut) => ({ results: f.results, suppressed: f.suppressed ?? [] });

describe('scan paths', () => {
  test('stdin, one file, two files and --jobs 2 report the same findings for the same text', () => {
    const stdin = names.map((n) => findings(JSON.parse(cli(['-'], readFileSync(join(dir, n), 'utf-8'))) as FileOut));
    const one = names.map((n) => findings(JSON.parse(cli([n])) as FileOut));
    const many = (jobs: string) =>
      (JSON.parse(cli([...names, '--jobs', jobs])) as { files: FileOut[] }).files.map(findings);

    for (const f of stdin) expect(f.results.length).toBeGreaterThan(0);
    expect(stdin.some((f) => f.suppressed.length > 0)).toBe(true);
    expect(one).toEqual(stdin);
    expect(many('1')).toEqual(stdin);
    expect(many('2')).toEqual(stdin);
  }, 60_000);
});
