import { describe, expect, test } from 'bun:test';
import { join } from 'node:path';
import { InventoryError, loadInventory, parseInventory, reconcileInventory } from '../src/scanInventory';
import type { ObservedInventoryScan } from '../src/scanInventory';

const inventory = (devices: unknown[]): string => JSON.stringify({ devices });

describe('inventory JSON', () => {
  test('loads a manifest and normalizes its paths and defaults', () => {
    expect(loadInventory(join(import.meta.dir, 'fixtures/scan-inventory.json'))).toEqual([
      { deviceId: 'edge', path: 'configs/edge.cfg', required: true },
      { deviceId: 'lab', path: 'configs/lab.cfg', required: false, capturedAt: '2026-12-12T08:00:00+02:00' },
    ]);
  });

  test('reports unreadable files and malformed JSON as inventory errors', () => {
    expect(() => loadInventory(join(import.meta.dir, 'fixtures/nonexistent-inventory.json'))).toThrow(InventoryError);
    expect(() => parseInventory('{private payload')).toThrow('Inventory is not valid JSON');
    expect(() => parseInventory('[]')).toThrow('devices');
  });

  test('rejects invalid entry fields and paths outside the shared root', () => {
    const device = { deviceId: 'edge', path: 'configs/edge.cfg' };
    for (const path of ['', '.', '../edge.cfg', 'configs/../../edge.cfg', '/edge.cfg', 'C:/edge.cfg', 'configs/']) {
      expect(() => parseInventory(inventory([{ ...device, path }]))).toThrow('path');
    }
    expect(() => parseInventory(inventory([{ ...device, deviceId: ' ' }]))).toThrow('deviceId');
    expect(() => parseInventory(inventory([{ ...device, required: 'false' }]))).toThrow('required');
    for (const capturedAt of ['2026-12-12', '2026-02-29T08:00:00Z', '2026-12-12T08:00:00', '2026-12-12T24:00:00Z']) {
      expect(() => parseInventory(inventory([{ ...device, capturedAt }]))).toThrow('capturedAt');
    }
  });

  test('rejects duplicate IDs and duplicate normalized paths', () => {
    const device = { deviceId: 'edge', path: 'configs/edge.cfg' };
    expect(() => parseInventory(inventory([device, { deviceId: 'edge', path: 'other.cfg' }]))).toThrow('duplicate device ID');
    expect(() => parseInventory(inventory([device, { deviceId: 'other', path: './configs/lab/../edge.cfg' }]))).toThrow('duplicate path');
  });
});

describe('inventory reconciliation', () => {
  const devices = parseInventory(inventory([
    { deviceId: 'unsupported', path: 'asa.cfg', capturedAt: '2026-12-13T01:00:00Z' },
    { deviceId: 'missing-optional', path: 'lab.cfg', required: false },
    { deviceId: 'boundary', path: 'edge.cfg', capturedAt: '2026-12-12T01:00:00+01:00' },
    { deviceId: 'no-time', path: 'plain.cfg' },
    { deviceId: 'missing-required', path: 'branch.cfg' },
    { deviceId: 'partial', path: 'junos.conf', capturedAt: '2026-12-11T23:59:59Z' },
  ]));
  const observations: ObservedInventoryScan[] = [
    { path: 'junos.conf', state: 'partial' },
    { path: 'extra/z.cfg', state: 'scanned' },
    { path: 'asa.cfg', state: 'unsupported' },
    { path: 'plain.cfg', state: 'error' },
    { path: './edge.cfg', state: 'scanned' },
    { path: 'extra/a.cfg', state: 'undetected' },
  ];

  test('reports missing devices, scan state, collector freshness and unexpected paths in stable order', () => {
    const policy = { now: new Date('2026-12-13T00:00:00Z'), maxAgeMs: 86_400_000 };
    const report = reconcileInventory(devices, observations, policy);
    expect(report.devices.map(({ deviceId, state, required, freshness }) => [deviceId, state, required, freshness])).toEqual([
      ['boundary', 'scanned', true, 'fresh'],
      ['missing-optional', 'missing', false, undefined],
      ['missing-required', 'missing', true, undefined],
      ['no-time', 'error', true, 'unknown'],
      ['partial', 'partial', true, 'stale'],
      ['unsupported', 'unsupported', true, 'future'],
    ]);
    expect(report.unexpected).toEqual([
      { path: 'extra/a.cfg', state: 'undetected' },
      { path: 'extra/z.cfg', state: 'scanned' },
    ]);
    expect(reconcileInventory([...devices].reverse(), [...observations].reverse(), policy)).toEqual(report);
  });

  test('omits freshness checks without a policy and rejects ambiguous duplicate observations', () => {
    expect(reconcileInventory(devices, observations).devices.every((device) => !('freshness' in device))).toBe(true);
    expect(() => reconcileInventory(devices, [...observations, { path: 'edge.cfg', state: 'error' }])).toThrow('duplicate observed path');
  });
});
