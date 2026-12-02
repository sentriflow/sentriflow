import { describe, expect, test } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'failclosed-'));
const cfg = join(dir, 'r1.cfg');
writeFileSync(cfg, 'hostname r1\n');

function rule(check: unknown): string {
  return JSON.stringify({
    version: '1.0',
    rules: [
      {
        id: 'ORG-T-001',
        metadata: { level: 'error', obu: 'net', owner: 'o' },
        check,
        failureMessage: 'x',
      },
    ],
  });
}

function write(name: string, content: string): string {
  const p = join(dir, name);
  writeFileSync(p, content);
  return p;
}

function run(args: string[], cwd = dir) {
  const p = Bun.spawnSync(
    ['bun', entry, cfg, '-v', 'cisco-ios', '--allow-external', '-q', '-f', 'json', ...args],
    { stdout: 'pipe', stderr: 'pipe', cwd }
  );
  return { code: p.exitCode ?? -1, stderr: p.stderr.toString(), stdout: p.stdout.toString() };
}

describe('explicit rule sources fail closed (exit 2)', () => {
  test('--json-rules with invalid JSON', () => {
    const r = run(['--json-rules', write('bad.json', '{ nope')]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Invalid JSON');
  });

  test('--json-rules with schema error', () => {
    const r = run(['--json-rules', write('schema.json', '{"version":"1.0"}')]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Invalid JSON rules file');
  });

  test('--json-rules with a rule rejected at load time (unsafe expression)', () => {
    const f = write('unsafe.json', rule({ type: 'expr', expr: 'process.exit(1)' }));
    const r = run(['--json-rules', f]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Invalid or unsafe expression');
  });

  test('--json-rules with a missing file', () => {
    const r = run(['--json-rules', join(dir, 'missing.json')]);
    expect(r.code).toBe(2);
  });

  test('--pack with a bad path', () => {
    const r = run(['--pack', join(dir, 'missing-pack.js')]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('missing-pack.js');
  });

  test('--strict-packs is still accepted (deprecated no-op)', () => {
    const r = run(['--strict-packs', '--pack', join(dir, 'missing-pack.js')]);
    expect(r.code).toBe(2);
  });

  test('explicit --config with a bad jsonRules entry', () => {
    const c = write(
      'explicit.config.js',
      `export default ${JSON.stringify({ jsonRules: [join(dir, 'bad.json')] })};`
    );
    write('bad.json', '{ nope');
    const r = run(['--config', c]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Invalid JSON');
  });

  test('cwd-auto-loaded config with a bad jsonRules entry', () => {
    const sub = mkdtempSync(join(tmpdir(), 'failclosed-auto-'));
    writeFileSync(join(sub, 'bad.json'), '{ nope');
    writeFileSync(
      join(sub, 'sentriflow.config.js'),
      `export default ${JSON.stringify({ jsonRules: [join(sub, 'bad.json')] })};`
    );
    const r = run([], sub);
    expect(r.code).toBe(2);
  });

  test('--rules with an invalid entry', () => {
    const f = write(
      'rules-invalid.mjs',
      `export default [{ id: 'bad-no-check' }, { id: 'ORG-T-002', selector: 'hostname', metadata: { level: 'error', obu: 'net', owner: 'o' }, check: () => ({ passed: true, message: '', ruleId: 'ORG-T-002' }) }];`
    );
    const r = run(['--rules', f]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('bad-no-check');
  });

  test('config rules with an invalid entry', () => {
    const c = write(
      'cfg-rules-invalid.config.mjs',
      `export default { rules: [{ id: 'bad-no-check' }] };`
    );
    const r = run(['--config', c]);
    expect(r.code).toBe(2);
  });

  test('valid --json-rules file is unaffected', () => {
    const f = write('ok.json', rule({ type: 'match', pattern: '^hostname' }));
    const r = run(['--json-rules', f]);
    expect(r.code).toBe(1); // rule fires on 'hostname r1' -> error finding
    expect(r.stderr).not.toContain('Failed to load');
  });
});
