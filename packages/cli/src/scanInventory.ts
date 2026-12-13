import { readFileSync } from 'node:fs';
import { posix } from 'node:path';
import { describeLoadError } from './errorText';

export class InventoryError extends Error {
  override name = 'InventoryError';
}

export interface InventoryDevice {
  deviceId: string;
  /** Slash-separated path relative to the same root as observations. */
  path: string;
  /** Time reported by the collector, with an explicit timezone. */
  capturedAt?: string;
  required: boolean;
}

export type InventoryScanState = 'scanned' | 'partial' | 'unsupported' | 'undetected' | 'error';

export interface ObservedInventoryScan {
  path: string;
  state: InventoryScanState;
}

export interface InventoryCoverage {
  devices: Array<InventoryDevice & {
    state: InventoryScanState | 'missing';
    /** Set only for an observed path when a freshness policy was supplied. */
    freshness?: 'fresh' | 'stale' | 'unknown' | 'future';
  }>;
  unexpected: ObservedInventoryScan[];
}

export interface InventoryFreshnessPolicy {
  now: Date;
  maxAgeMs: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// Match paths lexically so an inventory can also describe files absent on disk.
const CONTROL = /\p{Cc}/u;

function relativePath(value: unknown, label: string): string {
  if (typeof value === 'string' && value.trim() && !CONTROL.test(value) && !value.includes('\\') &&
      !posix.isAbsolute(value) && !/^[A-Za-z][A-Za-z\d+.-]*:/.test(value) && !value.endsWith('/')) {
    const path = posix.normalize(value);
    if (path !== '.' && path !== '..' && !path.startsWith('../')) return path;
  }
  throw new InventoryError(`${label} path must be a relative file path using / separators`);
}

function isCaptureTime(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value) ||
      !Number.isFinite(Date.parse(value))) return false;
  // Date.parse can normalize an impossible date, such as February 29 in a non-leap year.
  const date = value.slice(0, 10);
  return new Date(`${date}T00:00:00Z`).toISOString().slice(0, 10) === date;
}

/** Reads `{ devices: [{ deviceId, path, capturedAt?, required? }] }` as JSON. */
export function parseInventory(json: string): InventoryDevice[] {
  let manifest: unknown;
  try {
    manifest = JSON.parse(json.replace(/^\uFEFF/, ''));
  } catch {
    throw new InventoryError('Inventory is not valid JSON');
  }
  if (!isRecord(manifest) || !Array.isArray(manifest.devices)) {
    throw new InventoryError('Inventory must contain a devices array');
  }

  const ids = new Set<string>();
  const paths = new Set<string>();
  return manifest.devices.map((entry: unknown, index): InventoryDevice => {
    const label = `Inventory device ${index + 1}`;
    if (!isRecord(entry)) throw new InventoryError(`${label} must be an object`);
    const { capturedAt, required } = entry;
    if (typeof entry.deviceId !== 'string' || !entry.deviceId.trim() || CONTROL.test(entry.deviceId)) {
      throw new InventoryError(`${label} deviceId must be a non-empty string without control characters`);
    }
    const deviceId = entry.deviceId.trim();
    const path = relativePath(entry.path, label);
    if (capturedAt !== undefined && !isCaptureTime(capturedAt)) {
      throw new InventoryError(`${label} capturedAt must be an ISO timestamp with a timezone`);
    }
    if (required !== undefined && typeof required !== 'boolean') {
      throw new InventoryError(`${label} required must be a boolean`);
    }
    if (ids.has(deviceId)) throw new InventoryError(`${label} has a duplicate device ID (${deviceId})`);
    if (paths.has(path)) throw new InventoryError(`${label} has a duplicate path (${path})`);
    ids.add(deviceId);
    paths.add(path);
    return { deviceId, path, required: required ?? true, ...(capturedAt !== undefined && { capturedAt }) };
  });
}

export function loadInventory(filePath: string): InventoryDevice[] {
  let json: string;
  try {
    json = readFileSync(filePath, 'utf8');
  } catch (error) {
    throw new InventoryError(`Cannot read inventory: ${describeLoadError(error, 'read failed')}`);
  }
  return parseInventory(json);
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Compares parsed inventory entries with outcomes. Never reads config contents or file times. */
export function reconcileInventory(
  devices: readonly InventoryDevice[],
  observations: readonly ObservedInventoryScan[],
  policy?: InventoryFreshnessPolicy,
): InventoryCoverage {
  const now = policy?.now.getTime();
  if (policy && (!Number.isFinite(now) || !Number.isFinite(policy.maxAgeMs) || policy.maxAgeMs < 0)) {
    throw new InventoryError('Inventory freshness requires a valid time and non-negative maxAgeMs');
  }

  const observed = new Map<string, InventoryScanState>();
  for (const { path, state } of observations) {
    const normalized = relativePath(path, 'Observed');
    if (observed.has(normalized)) throw new InventoryError(`Inventory has a duplicate observed path (${normalized})`);
    observed.set(normalized, state);
  }

  const coverage: InventoryCoverage['devices'] = [...devices].sort((a, b) => compare(a.deviceId, b.deviceId)).map((device) => {
    const state = observed.get(device.path);
    if (state === undefined) return { ...device, state: 'missing' };
    observed.delete(device.path);
    if (!policy || now === undefined) return { ...device, state };
    if (device.capturedAt === undefined) return { ...device, state, freshness: 'unknown' };
    const age = now - Date.parse(device.capturedAt);
    const freshness = age < 0 ? 'future' : age > policy.maxAgeMs ? 'stale' : 'fresh';
    return { ...device, state, freshness };
  });

  const unexpected = [...observed].sort(([a], [b]) => compare(a, b)).map(([path, state]) => ({ path, state }));
  return { devices: coverage, unexpected };
}
