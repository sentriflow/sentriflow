import { describe, expect, test } from 'bun:test';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'failon-'));
const cfg = join(dir, 'r1.cfg');
writeFileSync(cfg, 'hostname r1\nenable password cisco\nsnmp-server community public RW\n');

function run(...args: string[]): number {
  const p = Bun.spawnSync(['bun', entry, cfg, '--allow-external', '-q', '-f', 'json', ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return p.exitCode ?? -1;
}

describe('--fail-on exit codes', () => {
  test('default (error) exits 1 when an error-level rule fails', () => {
    expect(run()).toBe(1);
  });
  test.each(['error', 'warning', 'info'])('%s exits 1 with error findings', (lvl) => {
    expect(run('--fail-on', lvl)).toBe(1);
  });
  test('never exits 0 despite findings', () => {
    expect(run('--fail-on', 'never')).toBe(0);
  });
  test('invalid value exits 2', () => {
    expect(run('--fail-on', 'bogus')).toBe(2);
  });
  test('cleanup', () => {
    rmSync(dir, { recursive: true, force: true });
  });
});
