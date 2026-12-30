import { effectivePeerExpected, type PeerPolicyResult } from './peer-policy';
import type { ConsistencyPolicyResult, ConsistencyPolicyUnassessed } from './policy';
import { consistencyLabels, isConsistencyVendor, type ConsistencyDimension, type ConsistencyGroup, type ConsistencyReport } from './types';

export type PolicyImpactBucket = 'matched' | 'mismatched' | 'unassessed';

interface PolicyImpactScope {
  vendor: string;
  group: string;
  dimension: ConsistencyDimension;
}

export interface PolicyImpactRow extends PolicyImpactScope, Record<PolicyImpactBucket, number> {}

export interface PolicyImpactGap {
  vendor?: string;
  group?: string;
  deviceId?: string;
  reason: string;
  lines: number[];
}

export interface PolicyImpactEvidence extends PolicyImpactScope {
  deviceId?: string;
  lines: number[];
  reason?: string;
}

export interface PolicyDeviceImpact extends PolicyImpactEvidence {
  deviceId: string;
  bucket: PolicyImpactBucket;
}

export interface PolicyImpact extends Record<PolicyImpactBucket, number> {
  status: ConsistencyPolicyResult['status'];
  exitCode: 0 | 1 | 2;
  /** Eligible devices with at least one effective expected setting. */
  devices: number;
  untargeted: number;
  rows: PolicyImpactRow[];
  /** Coverage findings that cannot be attributed to a targeted setting. */
  gaps: PolicyImpactGap[];
}

type PolicyResult = ConsistencyPolicyResult | PeerPolicyResult;


type DeviceEvidence = Pick<PolicyImpactEvidence, 'deviceId' | 'lines' | 'reason'>;

const dimensions = Object.keys(consistencyLabels) as ConsistencyDimension[];
const priority: Record<PolicyImpactBucket, number> = { matched: 0, mismatched: 1, unassessed: 2 };
const exitCodes = { pass: 0, mismatch: 1, incomplete: 2 } as const;

function scopeKey(vendor: string, group: string, dimension: ConsistencyDimension): string {
  return JSON.stringify([vendor, group, dimension]);
}

function expectedDimensions({ vendor, group }: ConsistencyGroup, result: PolicyResult): ConsistencyDimension[] {
  if (!isConsistencyVendor(vendor)) return [];
  const expected = result.version === 1
    ? (result.vendor === vendor ? result.expected : {})
    : effectivePeerExpected(result, vendor, group);
  return dimensions.filter(dimension => Object.hasOwn(expected, dimension));
}

function settingFindings<T extends { vendor?: string; group?: string; dimension?: ConsistencyDimension }>(
  findings: readonly T[], result: PolicyResult,
): Map<string, T[]> {
  const indexed = new Map<string, T[]>();
  for (const finding of findings) {
    const vendor = result.version === 1 ? result.vendor : finding.vendor;
    if (vendor === undefined || finding.group === undefined || finding.dimension === undefined) continue;
    const key = scopeKey(vendor, finding.group, finding.dimension);
    const entries = indexed.get(key);
    if (entries) entries.push(finding);
    else indexed.set(key, [finding]);
  }
  return indexed;
}

function collectDeviceIds(group: ConsistencyGroup): Set<string> {
  const ids = new Set<string>();
  for (const check of group.checks) {
    for (const id of check.unknown) ids.add(id);
    for (const variant of check.variants) {
      for (const { deviceId } of variant.devices) ids.add(deviceId);
    }
  }
  return ids;
}

function visitSetting(
  group: ConsistencyGroup,
  dimension: ConsistencyDimension,
  deviceIds: Set<string>,
  unknown: readonly ConsistencyPolicyUnassessed[],
  mismatches: readonly (DeviceEvidence & { deviceId: string })[],
  visit: (bucket: PolicyImpactBucket, entry: DeviceEvidence) => void,
): void {
  const check = group.checks.find(entry => entry.dimension === dimension);
  const settingIssue = unknown.find(entry => entry.deviceId === undefined);
  const unknownDevices = new Map(unknown.map(entry => [entry.deviceId, entry]));
  const mismatchedIds = new Set(mismatches.map(entry => entry.deviceId));
  const seen = new Set<string>();
  for (const variant of check?.variants ?? []) {
    for (const entry of variant.devices) {
      if (seen.has(entry.deviceId)) continue;
      const issue = unknownDevices.get(entry.deviceId) ?? settingIssue;
      visit(issue ? 'unassessed' : mismatchedIds.has(entry.deviceId) ? 'mismatched' : 'matched',
        issue ? { ...entry, lines: issue.lines.length ? issue.lines : entry.lines, reason: issue.reason } : entry);
      seen.add(entry.deviceId);
    }
  }
  for (const deviceId of deviceIds) {
    if (seen.has(deviceId)) continue;
    const issue = unknownDevices.get(deviceId) ?? settingIssue;
    visit('unassessed', { deviceId, lines: issue?.lines ?? [], reason: issue?.reason ?? 'No reliable observation is available.' });
  }
  // The report's count can still identify missing coverage when it has no checks with device IDs.
  for (let index = deviceIds.size; index < group.devices; index++) {
    visit('unassessed', { lines: settingIssue?.lines ?? [], reason: settingIssue?.reason ?? 'No reliable observation is available.' });
  }
}

/** Summarize the policy gate and partition targeted devices, with unknowns taking precedence. */
export function buildPolicyImpact(
  report: ConsistencyReport, result: PolicyResult, visitDevice?: (device: PolicyDeviceImpact) => void,
): PolicyImpact {
  const deviceBuckets = new Map<string, PolicyDeviceImpact>();
  const unknown = settingFindings(result.unassessed, result);
  const mismatches = settingFindings(result.mismatches, result);
  const rows: PolicyImpactRow[] = [];
  let devices = 0;
  let untargeted = 0;
  for (const group of report.groups) {
    const targeted = expectedDimensions(group, result);
    if (!targeted.length) {
      untargeted += group.devices;
      continue;
    }
    if (!group.devices) continue;
    devices += group.devices;
    const ids = collectDeviceIds(group);
    for (const dimension of targeted) {
      const row = { vendor: group.vendor, group: group.group, dimension, matched: 0, mismatched: 0, unassessed: 0 };
      const key = scopeKey(group.vendor, group.group, dimension);
      visitSetting(group, dimension, ids, unknown.get(key) ?? [], mismatches.get(key) ?? [], (bucket, { deviceId, lines, reason }) => {
        row[bucket]++;
        if (deviceId === undefined) return;
        const previous = deviceBuckets.get(deviceId);
        if (!previous || priority[bucket] > priority[previous.bucket] ||
            (bucket === previous.bucket && !previous.lines.length && lines.length)) {
          deviceBuckets.set(deviceId, { deviceId, bucket, vendor: row.vendor, group: row.group, dimension, lines, reason });
        }
      });
      rows.push(row);
    }
  }
  const totals = { matched: 0, mismatched: 0, unassessed: devices - deviceBuckets.size };
  for (const device of deviceBuckets.values()) {
    totals[device.bucket]++;
    visitDevice?.(device);
  }
  const gaps: PolicyImpactGap[] = [];
  for (const entry of result.unassessed) {
    if (entry.dimension !== undefined) continue;
    const vendor = 'vendor' in entry && typeof entry.vendor === 'string' ? entry.vendor
      : result.version === 1 && entry.deviceId === undefined && entry.group === undefined ? result.vendor
      : undefined;
    gaps.push({ ...entry, ...(vendor !== undefined && { vendor }) });
  }
  return {
    status: result.status, exitCode: exitCodes[result.status], devices, ...totals, untargeted,
    rows, gaps,
  };
}

/** Retrieve source evidence for a setting bucket. */
export function getPolicyImpactEvidence(
  report: ConsistencyReport, result: PolicyResult, row: PolicyImpactScope, bucket: PolicyImpactBucket,
): PolicyImpactEvidence[] {
  const { vendor, group, dimension } = row;
  const source = report.groups.find(entry => entry.vendor === vendor && entry.group === group);
  if (!source?.devices || !expectedDimensions(source, result).includes(dimension)) return [];

  const key = scopeKey(vendor, group, dimension);
  const unknown = settingFindings(result.unassessed, result).get(key) ?? [];
  const mismatches = settingFindings(result.mismatches, result).get(key) ?? [];
  const evidence: PolicyImpactEvidence[] = [];
  visitSetting(source, dimension, collectDeviceIds(source), unknown, mismatches, (outcome, entry) => {
    if (outcome === bucket) evidence.push({ vendor, group, dimension, ...entry });
  });
  return evidence;
}
