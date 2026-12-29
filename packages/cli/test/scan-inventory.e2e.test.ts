import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { MAX_CONFIG_SIZE } from '@sentriflow/core';
import type { InventoryCoverage } from '../src/scanInventory';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'sf-inventory-'));
const root = join(dir, 'workspace');
mkdirSync(join(root, 'configs'), { recursive: true });
mkdirSync(join(root, 'empty'));
const data = {
  devices: [
    { deviceId: 'edge', path: 'edge.cfg', capturedAt: '2000-01-01T00:00:00Z' },
    { deviceId: 'asa', path: 'asa.cfg' },
    { deviceId: 'unknown', path: 'unknown.cfg' },
    { deviceId: 'junos', path: 'junos.cfg' },
    { deviceId: 'large', path: 'large.cfg' },
    { deviceId: 'missing', path: 'missing.cfg', required: false },
  ],
};
writeFileSync(join(root, 'inventory.json'), JSON.stringify(data));
writeFileSync(join(dir, 'outside.json'), JSON.stringify(data));
const edge = 'version 15.2\nhostname edge\nenable password cisco\n';
writeFileSync(join(root, 'configs/edge.cfg'), edge);
writeFileSync(join(root, 'configs/extra.cfg'), edge);
writeFileSync(join(root, 'configs/asa.cfg'), ': ASA Version 9.8(1)\nhostname fw\n');
writeFileSync(join(root, 'configs/unknown.cfg'), 'unrelated text\n');
writeFileSync(join(root, 'configs/junos.cfg'), 'set system host-name lab\nset apply-groups GROUP_CANARY\n');
writeFileSync(join(root, 'configs/large.cfg'), '');
truncateSync(join(root, 'configs/large.cfg'), MAX_CONFIG_SIZE + 1);

afterAll(() => rmSync(dir, { recursive: true, force: true }));

function run(args: string[]) {
  const result = Bun.spawnSync([process.execPath, entry, '--no-config', ...args], {
    cwd: root,
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return { code: result.exitCode, stdout: result.stdout.toString(), stderr: result.stderr.toString() };
}

test('adds directory coverage without rewriting the ordinary JSON results or exit code', () => {
  const args = ['-D', 'configs', '--fail-on', 'never'];
  const plain = run(args);
  const withInventory = run([...args, '--inventory', 'inventory.json', '--inventory-max-age-hours', '12']);
  expect(withInventory.code).toBe(2);
  expect(withInventory.code).toBe(plain.code);
  const { coverage, ...scan } = JSON.parse(withInventory.stdout) as { coverage: InventoryCoverage };
  expect(scan).toEqual(JSON.parse(plain.stdout));
  expect(coverage.devices.map(({ deviceId, state, freshness }) => [deviceId, state, freshness])).toEqual([
    ['asa', 'unsupported', 'unknown'], ['edge', 'scanned', 'stale'], ['junos', 'partial', 'unknown'],
    ['large', 'error', 'unknown'], ['missing', 'missing', undefined], ['unknown', 'undetected', 'unknown'],
  ]);
  expect(coverage.unexpected).toEqual([{ path: 'extra.cfg', state: 'scanned' }]);
});

test('reports missing devices in an empty directory and preserves its exit code', () => {
  const args = ['-D', 'empty', '--inventory', 'inventory.json'];
  const json = run(args);
  expect(json.code).toBe(2);
  expect(json.stderr).toContain('No configuration files found');
  const report = JSON.parse(json.stdout) as { files: unknown[]; coverage: InventoryCoverage };
  expect(report.files).toEqual([]);
  expect(report.coverage.devices.map(({ state }) => state)).toEqual(Array(6).fill('missing'));
  const human = run([...args, '-f', 'human']);
  expect(human.code).toBe(2);
  expect(human.stdout).toContain('Inventory coverage');
  expect(human.stdout).toContain('"missing" ("missing.cfg", optional): missing');
});

test('keeps coverage and provenance in both reports when discovery is empty', () => {
  const args = ['-D', 'empty', '--inventory', 'inventory.json', '--provenance'];
  const json = run(args);
  expect(json.code).toBe(2);
  expect(JSON.parse(json.stdout)).toMatchObject({
    coverage: { devices: expect.any(Array) },
    provenance: { vendor: 'auto', cliVersion: expect.any(String) },
  });
  const human = run([...args, '-f', 'human']);
  expect(human.code).toBe(2);
  expect(human.stdout).toContain('Inventory coverage');
  expect(human.stdout).toContain('Rule selection:');
});

test('missing devices alone do not fail an otherwise successful scan', () => {
  const result = run(['-D', 'configs', '--glob', 'edge.cfg', '--fail-on', 'never', '--inventory', 'inventory.json']);
  expect(result.code).toBe(0);
  const { coverage } = JSON.parse(result.stdout) as { coverage: InventoryCoverage };
  expect(coverage.devices.find(({ deviceId }) => deviceId === 'missing')?.state).toBe('missing');
});

test.skipIf(process.platform === 'win32')('credits the logical inventory path when a glob scans only its symlink', () => {
  const captures = join(root, 'linked-captures');
  mkdirSync(captures);
  writeFileSync(join(captures, 'capture.cfg'), edge);
  symlinkSync('capture.cfg', join(captures, 'edge.cfg'));

  for (const path of ['edge.cfg', 'capture.cfg']) {
    writeFileSync(join(root, 'link-inventory.json'), JSON.stringify({ devices: [{ deviceId: 'edge', path }] }));
    const result = run(['-D', 'linked-captures', '--glob', 'edge.cfg', '--fail-on', 'never', '--inventory', 'link-inventory.json']);
    expect(result.code).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({
      summary: { filesScanned: 1 },
      coverage: { devices: [{ deviceId: 'edge', path, state: 'scanned' }], unexpected: [] },
    });
  }
});

test.skipIf(process.platform === 'win32')('credits one device for overlapping aliases and rejects duplicate captures', () => {
  const captures = join(root, 'in-root-aliases');
  mkdirSync(captures);
  writeFileSync(join(captures, 'capture.cfg'), edge);
  symlinkSync('capture.cfg', join(captures, 'first.cfg'));
  symlinkSync('capture.cfg', join(captures, 'second.cfg'));
  const first = { deviceId: 'first', path: 'first.cfg' };
  const manifest = join(root, 'aliases-inventory.json');
  const args = ['-D', 'in-root-aliases', '--fail-on', 'never', '--inventory', 'aliases-inventory.json'];
  writeFileSync(manifest, JSON.stringify({ devices: [first] }));
  const result = run(args);
  expect(result.code).toBe(0);
  expect(JSON.parse(result.stdout).coverage).toEqual({
    devices: [{ ...first, required: true, state: 'scanned' }],
    unexpected: [],
  });

  writeFileSync(manifest, JSON.stringify({ devices: [first, { deviceId: 'second', path: 'second.cfg' }] }));
  const duplicate = run(args);
  expect(duplicate.code).toBe(2);
  expect(duplicate.stderr).toContain('Inventory paths resolve to the same capture');
  expect(duplicate.stderr).toContain('first.cfg');
  expect(duplicate.stderr).toContain('second.cfg');
});

test.skipIf(process.platform === 'win32')('reports one unexpected target for overlapping symlinks outside the scan root', () => {
  mkdirSync(join(root, 'aliases'));
  symlinkSync('../configs/edge.cfg', join(root, 'aliases/first.cfg'));
  symlinkSync('../configs/edge.cfg', join(root, 'aliases/second.cfg'));
  writeFileSync(join(root, 'outside-root-inventory.json'), JSON.stringify({
    devices: [{ deviceId: 'first', path: 'first.cfg' }],
  }));
  const result = run(['-D', 'aliases', '--fail-on', 'never', '--inventory', 'outside-root-inventory.json']);
  expect(result.code).toBe(0);
  const { coverage } = JSON.parse(result.stdout) as { coverage: InventoryCoverage };
  expect(coverage.devices).toEqual([{ deviceId: 'first', path: 'first.cfg', required: true, state: 'missing' }]);
  expect(coverage.unexpected).toEqual([{ path: '../configs/edge.cfg', state: 'scanned' }]);
});

test.skipIf(process.platform === 'win32')('keeps symlinks outside the allowed directory boundary out of coverage', () => {
  mkdirSync(join(root, 'blocked-aliases'));
  writeFileSync(join(dir, 'outside.cfg'), edge);
  symlinkSync('../../outside.cfg', join(root, 'blocked-aliases/edge.cfg'));
  writeFileSync(join(root, 'blocked-inventory.json'), JSON.stringify({
    devices: [{ deviceId: 'edge', path: 'edge.cfg' }],
  }));
  const result = run(['-D', 'blocked-aliases', '--progress', '--fail-on', 'never', '--inventory', 'blocked-inventory.json']);
  expect(result.code).toBe(2);
  expect(result.stderr).toContain('File symlink points outside allowed directories');
  expect(JSON.parse(result.stdout)).toMatchObject({
    summary: { filesScanned: 0 },
    coverage: {
      devices: [{ deviceId: 'edge', path: 'edge.cfg', state: 'error' }],
      unexpected: [],
    },
  });
});

test.each([
  [['configs/edge.cfg', '--inventory', 'inventory.json'], 'directory'],
  [['-D', 'empty', '--inventory-max-age-hours', '12'], 'requires --inventory'],
  [['-D', 'empty', '--inventory', 'inventory.json', '--inventory-max-age-hours', 'Infinity'], 'hours'],
  [['-D', 'empty', '--inventory', 'inventory.json', '-f', 'sarif'], 'JSON or human'],
  [['-D', 'empty', '--inventory', '../outside.json'], 'outside allowed directories'],
] as const)('rejects an invalid inventory invocation (%j)', (args, message) => {
  const result = run([...args]);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe('');
  expect(result.stderr).toContain(message);
});

test.each([
  '{"devices":[],"devices":[]}',
  '{"devices":[{"path":"edge.cfg","deviceId":"edge","site":"first","s\\u0069te":"second"}]}',
])('rejects duplicate inventory JSON keys even when the decoded names are equal', (json) => {
  writeFileSync(join(root, 'duplicate-keys.json'), json);
  const result = run(['-D', 'configs', '--glob', 'edge.cfg', '--inventory', 'duplicate-keys.json', '--peer-group-by', 'site']);
  expect(result.code).toBe(2);
  expect(result.stdout).toBe('');
  expect(result.stderr).toContain('Inventory object keys must be unique');
});
