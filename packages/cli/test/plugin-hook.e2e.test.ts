/**
 * CLI plugin hook.
 *
 * The CLI imports plugins only from SENTRIFLOW_PLUGINS. A --pack file that is
 * not a JS/TS module is rejected with a plain "unsupported pack format" error
 * unless a plugin registered a loader for it. These tests prove the hook with
 * the fixture plugin in test/fixtures/plugin/fake-plugin.mjs.
 */
import { describe, expect, test, afterAll } from 'bun:test';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const fakePlugin = resolve(import.meta.dir, 'fixtures/plugin/fake-plugin.mjs');
const dir = mkdtempSync(join(tmpdir(), 'plugin-hook-'));
const cfg = join(dir, 'r1.cfg');
writeFileSync(cfg, 'hostname r1\nntp server 10.0.0.1\nbanner motd ^C hello ^C\n');

const UNSUPPORTED = 'unsupported pack format';

function writePack(name: string, content: string | Buffer): string {
  const p = join(dir, name);
  writeFileSync(p, content);
  return p;
}

function binaryPack(): Buffer {
  const buf = Buffer.alloc(96);
  buf.write('PACK', 0, 'ascii');
  return buf;
}

function run(args: string[], env: Record<string, string> = {}, unsetPlugins = false) {
  const base: Record<string, string | undefined> = { ...process.env, SENTRIFLOW_PLUGINS: '' };
  if (unsetPlugins) delete base.SENTRIFLOW_PLUGINS;
  const p = Bun.spawnSync(['bun', entry, ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...base, ...env },
  });
  return {
    code: p.exitCode ?? -1,
    stdout: p.stdout.toString(),
    stderr: p.stderr.toString(),
  };
}

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('without a plugin', () => {
  test.each([
    ['pack.grx2', binaryPack()],
    ['pack.grpx', binaryPack()],
    ['pack.bin', binaryPack()],
    ['pack.json', '{}'],
    ['no-extension', 'not a pack'],
  ])('%s is rejected as an unsupported pack format (exit 2)', (name, content) => {
    const pack = writePack(name, content);
    const r = run([cfg, '--allow-external', '-q', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(`${UNSUPPORTED}: ${name}`);
  });

  test('the unsupported-format error is only the generic message', () => {
    const pack = writePack('plain.grx2', binaryPack());
    const r = run([cfg, '--allow-external', '-q', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr.trim()).toBe(`Error: [CONFIG_ERROR] ${UNSUPPORTED}: plain.grx2`);
  });

  test('the error names the pack by file name, not its absolute path', () => {
    const pack = writePack('private.bin', binaryPack());
    const r = run([cfg, '--allow-external', '-q', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(`${UNSUPPORTED}: private.bin`);
    expect(r.stderr).not.toContain(dir);
  });

  test('--strict-packs does not change the unsupported-format exit code', () => {
    const pack = writePack('strict.bin', binaryPack());
    const r = run([cfg, '--allow-external', '-q', '--strict-packs', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(UNSUPPORTED);
  });

  test('a plain JS rule pack still loads', () => {
    const pack = writePack(
      'plain.mjs',
      `export default {
  name: 'plain-pack',
  version: '1.0.0',
  publisher: 'tests',
  priority: 0,
  rules: [{
    id: 'PLAIN-001',
    selector: 'ntp server',
    metadata: { level: 'error', obu: 'tests', owner: 'tests' },
    check: (node) => ({ passed: false, message: 'plain pack', ruleId: 'PLAIN-001', nodeId: node.id, level: 'error', loc: node.loc }),
  }],
};
`
    );
    const r = run([cfg, '--allow-external', '-q', '-f', 'json', '--pack', pack]);
    expect(r.stderr).toContain('Packs: 1 of 1 loaded (1 rules)');
    expect(r.stdout).toContain('PLAIN-001');
    expect(r.code).toBe(1);
  });

  test('a .fakepack file is not understood without the plugin', () => {
    const pack = writePack('no-plugin.fakepack', 'ntp server');
    const r = run([cfg, '--allow-external', '-q', '-f', 'json', '--pack', pack]);
    expect(r.stdout).not.toContain('FAKE-001');
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(`${UNSUPPORTED}: no-plugin.fakepack`);
  });

  test('with SENTRIFLOW_PLUGINS unset no plugin is loaded', () => {
    const help = run(['--help'], {}, true);
    expect(help.code).toBe(0);
    expect(help.stdout).not.toContain('fake-hello');
    const r = run([cfg, '--allow-external', '-q', '-f', 'json'], {}, true);
    expect(r.code).not.toBe(2);
    expect(r.stderr).not.toContain('Failed to load plugin');
  });
});

describe('with the fixture plugin', () => {
  const env = { SENTRIFLOW_PLUGINS: fakePlugin };

  test('plugin pack loader loads a made-up pack format and its rule runs', () => {
    const pack = writePack('rules.fakepack', 'ntp server\n');
    const r = run([cfg, '--allow-external', '-q', '-f', 'json', '--pack', pack], env);
    expect(r.stderr).toContain('Packs: 1 of 1 loaded (1 rules)');
    expect(r.stdout).toContain('FAKE-001');
    expect(r.stdout).toContain('fake plugin flagged \\"ntp server 10.0.0.1\\" (token=none)');
    expect(r.code).toBe(1);
  });

  test('options the plugin registers reach its pack loader', () => {
    const pack = writePack('token.fakepack', 'ntp server\n');
    const r = run(
      [cfg, '--allow-external', '-q', '-f', 'json', '--fake-token', 's3cret', '--pack', pack],
      env
    );
    expect(r.stdout).toContain('(token=s3cret)');
  });

  test('plugin commands are registered', () => {
    const help = run(['--help'], env);
    expect(help.stdout).toContain('fake-hello');
    const r = run(['fake-hello'], env);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/^fake plugin loaded by sentriflow \d+\.\d+\.\d+/);
  });

  test('other pack formats are still unsupported when no plugin loader claims them', () => {
    const pack = writePack('still.bin', binaryPack());
    const r = run([cfg, '--allow-external', '-q', '--pack', pack], env);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(UNSUPPORTED);
  });

  test('a plugin that cannot be loaded stops the run (exit 2)', () => {
    const r = run([cfg, '--allow-external', '-q'], {
      SENTRIFLOW_PLUGINS: join(dir, 'missing-plugin.mjs'),
    });
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Failed to load plugin 'missing-plugin.mjs'");
    expect(r.stderr).not.toContain(dir);
  });
});
