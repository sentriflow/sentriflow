/**
 * CLI plugin hook (decision 0004).
 *
 * The open CLI knows nothing about encrypted packs or licences. Encrypted
 * pack files are rejected with a plain "unsupported pack format" error unless
 * a plugin registered a loader for them. These tests prove the hook with the
 * fixture plugin in test/fixtures/plugin/fake-plugin.mjs.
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

const UNSUPPORTED = 'unsupported pack format (encrypted packs need the SentriFlow licensing plugin)';

function writePack(name: string, content: string | Buffer): string {
  const p = join(dir, name);
  writeFileSync(p, content);
  return p;
}

function magicPack(magic: string): Buffer {
  const buf = Buffer.alloc(96);
  buf.write(magic, 0, 'ascii');
  return buf;
}

function run(args: string[], env: Record<string, string> = {}) {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', ...env },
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
    ['pack.grx2', magicPack('GRX2')],
    ['pack.grpx', magicPack('GRPX')],
    ['renamed.bin', magicPack('GRX2')],
    ['empty-looking.grx2', 'not really a pack'],
  ])('%s is rejected as an unsupported pack format (exit 2)', (name, content) => {
    const pack = writePack(name, content);
    const r = run([cfg, '--allow-external', '-q', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(UNSUPPORTED);
  });

  test('the error names the pack by file name, not its absolute path', () => {
    const pack = writePack('private.grx2', magicPack('GRX2'));
    const r = run([cfg, '--allow-external', '-q', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(`${UNSUPPORTED}: private.grx2`);
    expect(r.stderr).not.toContain(dir);
  });

  test('--strict-packs does not change the unsupported-format exit code', () => {
    const pack = writePack('strict.grx2', magicPack('GRX2'));
    const r = run([cfg, '--allow-external', '-q', '--strict-packs', '--pack', pack]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(UNSUPPORTED);
  });

  test('help lists no licensing options or stub commands', () => {
    const r = run(['--help']);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain('--license-key');
    expect(r.stdout).not.toContain('--show-machine-id');
    expect(r.stdout).not.toMatch(/^\s+(activate|update|offline|license)\b/m);
    expect(r.stdout.toLowerCase()).not.toContain('licensing');
  });

  test('--license-key is no longer a CLI option', () => {
    const r = run([cfg, '--allow-external', '--license-key', 'XXXX']);
    expect(r.code).not.toBe(0);
    expect(r.stderr).toContain("unknown option '--license-key'");
  });

  test('a .fakepack file is not understood without the plugin', () => {
    const pack = writePack('no-plugin.fakepack', 'ntp server');
    const r = run([cfg, '--allow-external', '-q', '-f', 'json', '--pack', pack]);
    expect(r.stdout).not.toContain('FAKE-001');
    // Imported as a JS module, which fails: explicit sources fail closed (gecko#82)
    expect(r.code).toBe(2);
    expect(r.stderr).not.toContain('unsupported pack format');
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

  test('encrypted packs are still unsupported when no plugin loader claims them', () => {
    const pack = writePack('still.grx2', magicPack('GRX2'));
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
