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

test('missing devices alone do not fail an otherwise successful scan', () => {
  const result = run(['-D', 'configs', '--glob', 'edge.cfg', '--fail-on', 'never', '--inventory', 'inventory.json']);
  expect(result.code).toBe(0);
  const { coverage } = JSON.parse(result.stdout) as { coverage: InventoryCoverage };
  expect(coverage.devices.find(({ deviceId }) => deviceId === 'missing')?.state).toBe('missing');
});

test.skipIf(process.platform === 'win32')('reports one unexpected target for overlapping symlinks outside the scan root', () => {
  mkdirSync(join(root, 'aliases'));
  symlinkSync('../configs/edge.cfg', join(root, 'aliases/first.cfg'));
  symlinkSync('../configs/edge.cfg', join(root, 'aliases/second.cfg'));
  const result = run(['-D', 'aliases', '--fail-on', 'never', '--inventory', 'inventory.json']);
  expect(result.code).toBe(0);
  const { coverage } = JSON.parse(result.stdout) as { coverage: InventoryCoverage };
  expect(coverage.unexpected).toEqual([{ path: '../configs/edge.cfg', state: 'scanned' }]);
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
