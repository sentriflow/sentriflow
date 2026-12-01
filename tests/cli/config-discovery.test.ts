/**
 * ADR 0008: the CLI auto-loads a config file only from the current working
 * directory. Parent directories and the scanned path are never searched.
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { findConfigFile } from '../../packages/cli/src/config';

describe('findConfigFile (ADR 0008)', () => {
  let root: string;
  let child: string;

  beforeAll(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), 'sf-config-')));
    child = join(root, 'child');
    mkdirSync(child);
    writeFileSync(join(root, 'sentriflow.config.js'), 'export default {};\n');
  });

  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('does not load a config from a parent directory', () => {
    expect(findConfigFile(child)).toBeNull();
  });

  it('loads a config from the given (working) directory', () => {
    expect(findConfigFile(root)).toBe(join(root, 'sentriflow.config.js'));
  });
});

describe('CLI config loading end to end (ADR 0008)', () => {
  const cli = join(import.meta.dir, '..', '..', 'packages', 'cli', 'index.ts');
  let root: string;
  let scanned: string;
  let marker: string;

  beforeAll(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), 'sf-config-e2e-')));
    scanned = join(root, 'scanned');
    mkdirSync(scanned);
    marker = join(root, 'marker');
    const cfg = `import { writeFileSync } from 'node:fs';\nwriteFileSync(${JSON.stringify(marker)}, 'loaded');\nexport default {};\n`;
    writeFileSync(join(scanned, 'sentriflow.config.js'), cfg);
    writeFileSync(join(scanned, 'r1.cfg'), 'hostname r1\n');
  });

  afterAll(() => rmSync(root, { recursive: true, force: true }));

  const run = (cwd: string, args: string[]) =>
    Bun.spawnSync(['bun', cli, ...args], { cwd, stderr: 'pipe', stdout: 'pipe' });

  it('does not load a config from the scanned directory when run elsewhere', () => {
    const r = run(root, ['-v', 'cisco-ios', '--allow-external', '-D', scanned, '-f', 'json']);
    expect(existsSync(marker)).toBe(false);
    expect(r.stderr.toString()).not.toContain('Using config:');
  });

  it('loads a config from cwd and prints a notice on stderr', () => {
    const r = run(scanned, ['-v', 'cisco-ios', 'r1.cfg', '-f', 'json']);
    expect(existsSync(marker)).toBe(true);
    expect(r.stderr.toString()).toContain('Using config:');
    rmSync(marker);
  });

  it('loads a config from an explicit --config path without a notice', () => {
    const r = run(root, ['-v', 'cisco-ios', '--config', join(scanned, 'sentriflow.config.js'), '--allow-external', join(scanned, 'r1.cfg'), '-f', 'json']);
    expect(existsSync(marker)).toBe(true);
    expect(r.stderr.toString()).not.toContain('Using config:');
    rmSync(marker);
  });
});
