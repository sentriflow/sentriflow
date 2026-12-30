import { readFileSync } from 'node:fs';
import { ConsistencyPolicyError, parsePeerInventoryJsonText, validGroupLabel } from '@sentriflow/core';
import { isAbsolute, posix, relative, sep } from 'node:path';
import { describeLoadError } from './errorText';
import type { FileResults } from './sarif';
import type { DirectoryScanResult } from './scanner/DirectoryScanner';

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
  /** Optional explicit grouping metadata used by --consistency. */
  peerGroup?: string;
  site?: string;
  role?: string;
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

function groupingLabel(value: unknown, label: string, advisory = false): string | undefined {
  if (advisory) {
    const normalized = typeof value === 'string' && !CONTROL.test(value) ? value.trim() : undefined;
    return validGroupLabel(normalized) ? normalized : undefined;
  }
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !value.trim() || CONTROL.test(value)) {
    throw new InventoryError(`${label} must be a non-empty string without control characters`);
  }
  return value.trim();
}

/** Reads a device inventory, including requested grouping metadata. */
export function parseInventory(json: string, includePeerGroups = false, includeSiteRole: boolean | 'advisory' = false): InventoryDevice[] {
  let manifest: unknown;
  try {
    manifest = parsePeerInventoryJsonText(json);
  } catch (error) {
    throw new InventoryError(error instanceof ConsistencyPolicyError ? error.message : 'Inventory is not valid JSON');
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
    // Keep existing manifests and ordinary coverage output unchanged unless requested.
    const peerGroup = includePeerGroups ? groupingLabel(entry.peerGroup, label + ' peerGroup') : undefined;
    const site = includeSiteRole ? groupingLabel(entry.site, label + ' site', includeSiteRole === 'advisory') : undefined;
    const role = includeSiteRole ? groupingLabel(entry.role, label + ' role', includeSiteRole === 'advisory') : undefined;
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
    return {
      deviceId, path, required: required ?? true,
      ...(capturedAt !== undefined && { capturedAt }),
      ...(peerGroup !== undefined && { peerGroup }),
      ...(site !== undefined && { site }),
      ...(role !== undefined && { role }),
    };
  });
}

export function loadInventory(filePath: string, includePeerGroups = false, includeSiteRole: boolean | 'advisory' = false): InventoryDevice[] {
  let json: string;
  try {
    json = readFileSync(filePath, 'utf8');
  } catch (error) {
    throw new InventoryError(`Cannot read inventory: ${describeLoadError(error, 'read failed')}`);
  }
  return parseInventory(json, includePeerGroups, includeSiteRole);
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
    // Canonical scan paths may reach outside the scan root through allowed symlinks.
    // Such observations cannot match a manifest entry but still belong in unexpected.
    const normalized = posix.normalize(path);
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

const STATE_ORDER: Record<InventoryScanState, number> = {
  scanned: 0, partial: 1, undetected: 2, unsupported: 3, error: 4,
};

export function inventoryScanState({ skipped, warnings, partial }: FileResults): InventoryScanState {
  if (skipped?.code) return 'error';
  if (warnings?.some(({ code }) => code === 'UNSUPPORTED_FORMAT')) return 'unsupported';
  if (skipped) {
    // Vendor detection currently conveys known unsupported exports via its reason.
    return skipped.reason.endsWith('which is not yet supported') || skipped.reason.startsWith('XML configuration not recognised')
      ? 'unsupported' : 'undetected';
  }
  return partial ? 'partial' : 'scanned';
}

/** Keeps the most severe outcome when several inputs or symlink names reach the same file. */
export function worstOutcomes(
  files: readonly FileResults[],
  keyOf: (file: FileResults) => string = ({ filePath }) => filePath,
): Map<string, { file: FileResults; state: InventoryScanState }> {
  const byKey = new Map<string, { file: FileResults; state: InventoryScanState }>();
  for (const file of files) {
    const key = keyOf(file);
    const state = inventoryScanState(file);
    const prior = byKey.get(key);
    if (prior === undefined || STATE_ORDER[state] > STATE_ORDER[prior.state]) byKey.set(key, { file, state });
  }
  return byKey;
}

export interface ScannedInventory {
  coverage: InventoryCoverage;
  /** Scan outcomes keyed by the same logical paths used in coverage. */
  filesByPath: ReadonlyMap<string, FileResults>;
}

/** Reconciles the scan's outcomes and discovery errors for known inventory paths. */
export function buildInventoryCoverage(
  devices: readonly InventoryDevice[],
  root: string,
  files: readonly FileResults[],
  discovery: Pick<DirectoryScanResult, 'aliases' | 'errors'>,
  policy?: InventoryFreshnessPolicy,
): InventoryCoverage {
  return reconcileScannedInventory(devices, root, files, discovery, policy).coverage;
}

export function reconcileScannedInventory(
  devices: readonly InventoryDevice[],
  root: string,
  files: readonly FileResults[],
  discovery: Pick<DirectoryScanResult, 'aliases' | 'errors'>,
  policy?: InventoryFreshnessPolicy,
): ScannedInventory {
  // Multiple symlink names may have discovered the same canonical file.
  const byCanonicalFile = worstOutcomes(files);

  const toInventoryPath = (path: string): string => path.split(sep).join('/');
  const fromRoot = (file: string): string => toInventoryPath(relative(root, file));
  const expectedPaths = new Set(devices.map(({ path }) => path));
  const observed = new Map<string, InventoryScanState>();
  const filesByPath = new Map<string, FileResults>();
  for (const [canonicalPath, { file, state }] of byCanonicalFile) {
    const path = fromRoot(canonicalPath);
    const insideRoot = path !== '..' && !path.startsWith('../') && !isAbsolute(path);
    const aliases = insideRoot ? discovery.aliases.get(canonicalPath) ?? [] : [];
    const matches = new Set([path, ...aliases.map(toInventoryPath)].filter((candidate) => expectedPaths.has(candidate)));
    if (matches.size > 1) {
      throw new InventoryError(`Inventory paths resolve to the same capture: ${[...matches].map((match) => JSON.stringify(match)).join(', ')}`);
    }
    // Report one unexpected canonical target when the inventory names none of its discovered paths.
    const logicalPath = matches.values().next().value ?? path;
    observed.set(logicalPath, state);
    filesByPath.set(posix.normalize(logicalPath), file);
  }
  for (const error of discovery.errors) {
    const path = fromRoot(error.path);
    if (expectedPaths.has(path) && !observed.has(path)) observed.set(path, 'error');
  }
  const coverage = reconcileInventory(devices, [...observed].map(([path, state]) => ({ path, state })), policy);
  return { coverage, filesByPath };
}

export function formatInventoryCoverage(coverage: InventoryCoverage): string {
  const lines = ['Inventory coverage'];
  for (const { deviceId, path, required, state, freshness } of coverage.devices) {
    lines.push(`  ${JSON.stringify(deviceId)} (${JSON.stringify(path)}, ${required ? 'required' : 'optional'}): ${state}${freshness ? `, capture ${freshness}` : ''}`);
  }
  for (const { path, state } of coverage.unexpected) {
    lines.push(`  Unexpected ${JSON.stringify(path)}: ${state}`);
  }
  if (lines.length === 1) lines.push('  No devices or scan paths to report.');
  return lines.join('\n');
}
