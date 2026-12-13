// packages/cli/test/version.e2e.test.ts
//
// `sentriflow version` prints the CLI, core and Node.js versions and the built-in rule count.
// -V/--version stay bare, `-v` without a value gets a hint, and a file named `version` is still
// scanned as `./version`.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { builtInRuleIds } from '@sentriflow/rules-default';
import { VENDOR_HINT } from '../src/versionInfo';

const entry = resolve(import.meta.dir, '../index.ts');
const cliPkg: { version: string } = JSON.parse(readFileSync(resolve(import.meta.dir, '../package.json'), 'utf-8'));
const corePkg: { version: string } = JSON.parse(
  readFileSync(resolve(import.meta.dir, '../../core/package.json'), 'utf-8')
);
const dir = mkdtempSync(join(tmpdir(), 'version-e2e-'));

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const CONFIG = [
  'hostname edge-router-77',
  'snmp-server community public RO',
  'interface GigabitEthernet0/0',
  ' ip address 203.0.113.9 255.255.255.0',
  '!',
  '',
].join('\n');

const run = (args: string[], input?: string, cwd?: string) => {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
    ...(input === undefined ? {} : { stdin: Buffer.from(input) }),
    ...(cwd ? { cwd } : {}),
  });
  return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
};

const write = (name: string, text: string): void => {
  const file = join(dir, name);
  mkdirSync(resolve(file, '..'), { recursive: true });
  writeFileSync(file, text);
};

describe('sentriflow version', () => {
  test('-V and --version print the bare version', () => {
    for (const flag of ['-V', '--version']) {
      const r = run([flag]);
      expect(r.code).toBe(0);
      expect(r.out).toBe(`${cliPkg.version}\n`);
    }
  });

  test('sentriflow version prints the block', () => {
    const r = run(['version']);
    expect(r.code).toBe(0);
    const lines = r.out.split('\n');
    expect(lines[0]).toBe(`SentriFlow CLI    ${cliPkg.version}`);
    expect(lines[1]).toBe(`@sentriflow/core  ${corePkg.version}`);
    expect(lines[2]).toBe(`Built-in rules    ${builtInRuleIds.size}`);
    expect(lines[3]?.startsWith('Node.js           ')).toBe(true);
  });

  test('the rule count is the --list-rules count', () => {
    const listed: unknown = JSON.parse(run(['--no-config', '--list-rules', '--list-format', 'json']).out);
    expect(Array.isArray(listed) ? listed.length : -1).toBe(builtInRuleIds.size);
  });

  test('a file named version is scanned as ./version and as some/dir/version', () => {
    write('version', CONFIG);
    write('some/dir/version', CONFIG);
    expect(run(['./version', '-v', 'cisco-ios', '-f', 'json'], undefined, dir).out).toContain('"ruleId"');
    expect(run(['some/dir/version', '-v', 'cisco-ios', '-f', 'json'], undefined, dir).out).toContain('"ruleId"');
  });

  test('version after a file is a second file', () => {
    write('version', CONFIG);
    write('edge.cfg', CONFIG);
    const r = run(['edge.cfg', 'version', '-v', 'cisco-ios', '-f', 'json'], undefined, dir);
    expect(r.out).toContain('"filesScanned": 2');
  });

  test('bare version in a directory holding a file named version prints the block', () => {
    write('version', CONFIG);
    expect(run(['version'], undefined, dir).out.startsWith('SentriFlow CLI')).toBe(true);
  });

  test('version takes no arguments', () => {
    const r = run(['version', 'extra']);
    expect(r.code).not.toBe(0);
    expect(r.err).toContain('too many arguments');
    expect(r.out).not.toContain('"ruleId"');
  });

  test('-v without a value keeps the error and adds the hint', () => {
    for (const args of [['-v'], ['router.cfg', '--vendor']]) {
      const r = run(args);
      expect(r.code).toBe(1);
      expect(r.err).toContain("option '-v, --vendor <vendor>' argument missing");
      expect(r.err).toContain(VENDOR_HINT);
    }
  });

  test('an unknown vendor given through -v gets the hint too', () => {
    write('edge.cfg', CONFIG);
    for (const args of [['-v', 'edge.cfg'], ['-v', '-V', 'edge.cfg'], ['edge.cfg', '--vendor', 'nope']]) {
      const r = run(args, undefined, dir);
      expect(r.code).toBe(2);
      expect(r.err).toContain('Unknown vendor');
      expect(r.err).toContain(VENDOR_HINT);
    }
    const s = run(['sanitize', 'edge.cfg', '-v', 'nope'], undefined, dir);
    expect(s.code).toBe(2);
    expect(s.err).toContain(VENDOR_HINT);
  });

  test('a valid vendor error-free scan prints no hint', () => {
    write('edge.cfg', CONFIG);
    expect(run(['edge.cfg', '-v', 'cisco-ios'], undefined, dir).err).not.toContain(VENDOR_HINT);
  });

  test('-- does not escape the word version', () => {
    write('version', CONFIG);
    expect(run(['--', 'version'], undefined, dir).out.startsWith('SentriFlow CLI')).toBe(true);
  });

  test('--help names the version and the command', () => {
    const r = run(['--help']);
    expect(r.out).toContain(`SentriFlow Network Configuration Validator, version ${cliPkg.version}`);
    expect(r.out).toMatch(/^\s+version\s+Print the CLI/m);
  });
});

test('scan provenance is opt-in and identifies the rule selection and policy', () => {
  const args = ['-', '--no-config', '--vendor', 'cisco-ios', '--fail-on', 'never'];
  const baseline = run(args, CONFIG, dir);
  expect(JSON.parse(baseline.out)).not.toHaveProperty('provenance');

  const reported = run([...args, '--provenance'], CONFIG, dir);
  expect(reported.code).toBe(0);
  const { provenance } = JSON.parse(reported.out);
  const { ruleSelection, ...policy } = provenance;
  const rulesPkg = JSON.parse(readFileSync(resolve(import.meta.dir, '../../rules-default/package.json'), 'utf-8'));
  expect(policy).toEqual({
    cliVersion: cliPkg.version,
    coreVersion: corePkg.version,
    bundledRulesVersion: rulesPkg.version,
    vendor: 'cisco-ios',
    failOn: 'never',
    configMode: 'disabled',
  });
  expect(ruleSelection.count).toBeGreaterThan(0);
  expect(ruleSelection.sha256).toMatch(/^[a-f\d]{64}$/);

  const disabled = run([...args, '--provenance', '--disable', 'NET-SNMP-002'], CONFIG, dir);
  expect(JSON.parse(disabled.out).provenance.ruleSelection.sha256).not.toBe(ruleSelection.sha256);

  const sarif = run([...args, '--provenance', '--format', 'sarif'], CONFIG, dir);
  expect(JSON.parse(sarif.out).runs[0].properties.provenance).toEqual(provenance);

  const human = run([...args, '--provenance', '--format', 'human'], CONFIG, dir);
  expect(human.out).toContain(`SentriFlow ${cliPkg.version} (core ${corePkg.version}, bundled rules ${rulesPkg.version})`);
  expect(human.out).toContain(ruleSelection.sha256);
});

test('records the empty rule selection when vendor detection prevents the scan', () => {
  const unknown = 'unrecognized input for a version test\n';
  writeFileSync(join(dir, 'unknown.cfg'), unknown);
  for (const file of ['-', 'unknown.cfg']) {
    const args = [file, '--no-config', '--provenance'];
    const json = run(args, unknown, dir);
    expect(json.code).toBe(2);
    const { skipped, provenance } = JSON.parse(json.out);
    expect(skipped).toBe(true);
    expect(provenance).toMatchObject({ vendor: 'auto', ruleSelection: { count: 0 } });
    const sarif = run([...args, '--format', 'sarif'], unknown, dir);
    expect(sarif.code).toBe(2);
    expect(JSON.parse(sarif.out).runs[0].properties.provenance).toEqual(provenance);
  }
});
