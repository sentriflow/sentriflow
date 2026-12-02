import { describe, expect, test, afterAll } from 'bun:test';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'format-'));
const cfg = join(dir, 'r1.cfg');
writeFileSync(cfg, 'hostname r1\nenable password cisco\nsnmp-server community public RW\n');

function run(...args: string[]) {
  const p = Bun.spawnSync(['bun', entry, cfg, '--allow-external', '-q', ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('-f/--format validation', () => {
  test.each([['-f'], ['--format']])('unknown %s value exits 2 without printing results', (flag) => {
    const r = run(flag, 'xml');
    expect(r.code).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain("Invalid --format value 'xml'. Expected one of: json, human, sarif");
  });

  test('a known format in any case is accepted', () => {
    const r = run('-f', 'HUMAN');
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('problem');
    expect(r.stdout.trimStart().startsWith('{')).toBe(false);
  });
});

function runList(...args: string[]) {
  const p = Bun.spawnSync(['bun', entry, '--list-rules', '--no-config', ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

describe('--list-format validation', () => {
  test('unknown value exits 2 without listing rules', () => {
    const r = runList('--list-format', 'xml');
    expect(r.code).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(
      "Error: Invalid --list-format value 'xml'. Expected one of: table, json, csv"
    );
  });

  test('a known value in any case is accepted', () => {
    const r = runList('--list-format', 'JSON');
    expect(r.code).toBe(0);
    const parsed: unknown = JSON.parse(r.stdout);
    expect(Array.isArray(parsed)).toBe(true);
  });

  test('defaults to table', () => {
    const r = runList();
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/^ID\s+CATEGORY/);
  });
});
