/**
 * --pack path safety: size limit, working-directory boundary and symlinks.
 * Pack files are trusted code, so the path checks are the guard before import.
 */
import { describe, expect, test, afterAll } from 'bun:test';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, realpathSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const root = realpathSync(mkdtempSync(join(tmpdir(), 'pack-path-')));
const work = join(root, 'work');
const outside = join(root, 'outside');
mkdirSync(work);
mkdirSync(outside);
writeFileSync(join(work, 'r1.cfg'), 'hostname r1\nntp server 10.0.0.1\n');

const PACK = `export default {
  name: 'guard-pack',
  version: '1.0.0',
  publisher: 'tests',
  priority: 0,
  rules: [{
    id: 'GUARD-001',
    selector: 'ntp server',
    metadata: { level: 'error', obu: 'tests', owner: 'tests' },
    check: (node) => ({ passed: false, message: 'guard pack', ruleId: 'GUARD-001', nodeId: node.id, level: 'error', loc: node.loc }),
  }],
};
`;

const outsidePack = join(outside, 'outside.mjs');
writeFileSync(outsidePack, PACK);
const linkPack = join(work, 'link.mjs');
symlinkSync(outsidePack, linkPack);
// Just over the 5 MB pack limit; a valid module, so only the size can reject it.
const bigPack = join(work, 'big.mjs');
writeFileSync(bigPack, PACK + '//' + 'x'.repeat(5 * 1024 * 1024) + '\n');

function run(...args: string[]) {
  const p = Bun.spawnSync(['bun', entry, 'r1.cfg', '-q', '-f', 'json', ...args], {
    cwd: work,
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, SENTRIFLOW_PLUGINS: '' },
  });
  return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('--pack path safety', () => {
  test('a pack over 5 MB is rejected', () => {
    const r = run('--pack', 'big.mjs');
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('too large');
    expect(r.stdout).not.toContain('GUARD-001');
  });

  test('a pack outside the working directory is rejected without --allow-external', () => {
    const r = run('--pack', outsidePack);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('outside allowed directories');
    expect(r.stdout).not.toContain('GUARD-001');
  });

  test('a pack outside the working directory loads with --allow-external', () => {
    const r = run('--allow-external', '--pack', outsidePack);
    expect(r.stderr).toContain('Packs: 1 of 1 loaded (1 rules)');
    expect(r.stdout).toContain('GUARD-001');
    expect(r.code).toBe(1);
  });

  test('a symlink in the working directory to an outside pack is rejected', () => {
    const r = run('--pack', 'link.mjs');
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('outside allowed directories');
    expect(r.stdout).not.toContain('GUARD-001');
  });
});
