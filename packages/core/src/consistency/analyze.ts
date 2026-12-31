import { displayConsistencyValue } from './notices';
import type { ConsistencyPolicyResult } from './policy';
import { agreementLevel, implicitAccessSetting, consistencyDimensions, consistencyLabels, consistencyVendors, isConsistencyVendor, isNoticeDimension, type NoticeDimension, type NoticeMode, type NoticeModes, type NoticePreferences } from './types';
import type {
  ConsistencyCheck, ConsistencyDevice, ConsistencyDimension, ConsistencyGroup,
  ConsistencyProfile, ConsistencyReport,
} from './types';

interface Peer {
  deviceId: string;
  profile: ConsistencyProfile;
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Review an explicit selection across policy scopes using the same comparison as fleet analysis.
 * Callers supply distinct eligible captures on platforms that support this dimension.
 */
export function analyzeNoticeVariants(peers: readonly Peer[], dimension: NoticeDimension, mode: NoticeMode): ConsistencyCheck {
  return checkSetting(peers, dimension, mode);
}

function checkSetting(peers: readonly Peer[], dimension: ConsistencyDimension, mode?: NoticeMode): ConsistencyCheck {
  const unknown: string[] = [];
  const unassessed: ConsistencyCheck['unassessed'] = [];
  const vtyIssues: NonNullable<ConsistencyCheck['vtyIssues']> = [];
  const votes = new Map<string, ConsistencyCheck['variants'][number]>();
  const counts = new Map<string, number>();
  for (const { deviceId, profile } of peers) {
    if (dimension === 'managementAcl') {
      for (const issue of profile.vtyIssues ?? []) {
        vtyIssues.push({ ...issue, deviceId, lines: sortedLines(issue.lines) });
      }
    }
    const observation = profile[dimension];
    if (!observation) {
      unknown.push(deviceId);
      const issue = profile.issues?.[dimension];
      unassessed.push({
        deviceId,
        reason: issue?.reason ?? 'No reliable observation is available.',
        lines: sortedLines(issue?.lines ?? []),
      });
      continue;
    }
    const noticeKey = mode && observation.noticeKeys?.[mode];
    if (mode && mode !== 'exact' && observation.values.length && !noticeKey) {
      unknown.push(deviceId);
      unassessed.push({ deviceId, reason: 'The selected notice comparison is unavailable.', lines: observation.lines });
      continue;
    }
    const values = noticeKey ? [noticeKey] : [...new Set(observation.values)].sort();
    const key = JSON.stringify(values);
    const variant = votes.get(key) ?? { values, devices: [] };
    variant.devices.push({ deviceId, lines: sortedLines(observation.lines) });
    votes.set(key, variant);
    for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  const variants = [...votes.entries()]
    .sort(([aKey, a], [bKey, b]) => b.devices.length - a.devices.length || compare(aKey, bKey))
    .map(([, variant]) => variant);
  const frequencies = [...counts.entries()]
    .sort(([a, aCount], [b, bCount]) => bCount - aCount || compare(a, b))
    .map(([value, count]) => ({ value, count }));
  const compared = peers.length - unknown.length;
  const base = {
    dimension, ...(mode ? { noticeMode: mode } : {}), compared, unknown, variants, frequencies, unassessed,
    ...(vtyIssues.length ? { vtyIssues } : {}),
  };
  if (compared < 3) return { ...base, status: 'insufficient', outliers: [] };
  const largest = variants[0];
  const agreement = largest && agreementLevel(largest.devices.length, compared);
  if (!largest || !agreement) {
    return { ...base, status: 'no-majority', outliers: [] };
  }
  const outliers = variants.slice(1).flatMap(({ values, devices }) =>
    devices.map((device) => ({ ...device, values })));
  outliers.sort((a, b) => compare(a.deviceId, b.deviceId));
  return {
    ...base,
    status: outliers.length ? 'outliers' : 'consistent',
    agreement,
    majority: { count: largest.devices.length, values: largest.values },
    outliers,
  };
}

function sortedLines(lines: number[]): number[] {
  return [...new Set(lines)].sort((a, b) => a - b);
}

/** Caller supplies a unique ID for each distinct capture and an optional peer group. */
export function analyzeConsistency(devices: readonly ConsistencyDevice[], preferences: NoticePreferences | ((vendor: string, group: string) => NoticeModes | undefined) = {}): ConsistencyReport {
  const buckets = new Map<string, { group: string; vendor: string; peers: Peer[] }>();
  const excluded: ConsistencyReport['excluded'] = [];
  const seen = new Set<string>();
  const duplicateIds = new Set<string>();
  for (const { deviceId } of devices) {
    if (seen.has(deviceId)) duplicateIds.add(deviceId);
    seen.add(deviceId);
  }
  for (const { deviceId, group = 'selection', vendor, profile, excluded: reason } of devices) {
    if (duplicateIds.has(deviceId)) {
      if (seen.delete(deviceId)) excluded.push({ deviceId, reason: 'duplicate device ID' });
      continue;
    }
    if (reason || !profile || !vendor) {
      excluded.push({ deviceId, reason: reason || 'unsupported platform' });
      continue;
    }
    const key = JSON.stringify([group, vendor]);
    const bucket = buckets.get(key) ?? { group, vendor, peers: [] };
    bucket.peers.push({ deviceId, profile });
    buckets.set(key, bucket);
  }
  const groups: ConsistencyGroup[] = [];
  for (const { vendor, group, peers } of buckets.values()) {
    const modes = typeof preferences === 'function' ? preferences(vendor, group) :
      isConsistencyVendor(vendor) ? preferences[vendor] : undefined;
    peers.sort((a, b) => compare(a.deviceId, b.deviceId));
    groups.push({
      vendor, group, devices: peers.length,
      // Older library callers can still supply endpoint-only profiles.
      checks: consistencyDimensions(vendor)
        .filter(key => peers.some(peer => peer.profile[key] !== undefined))
        .map(key => checkSetting(peers, key, isNoticeDimension(key) ?
          modes?.[key] ?? 'exact' : undefined)),
    });
  }
  groups.sort((a, b) => compare(a.group, b.group) || compare(a.vendor, b.vendor));
  excluded.sort((a, b) => compare(a.deviceId, b.deviceId));
  return { groups, excluded };
}

function label(value: string): string {
  // Terminal-safe device IDs, paths and group labels.
  return JSON.stringify(value).replace(/[\u007f-\u009f\u2028-\u202e\u2066-\u2069]/g, (c) =>
    '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

function setting(values: string[], dimension: ConsistencyDimension): string {
  return values.length ? values.map(value => label(displayConsistencyValue(dimension, value))).join(', ') : 'no explicit setting';
}

function sourceLines(lines: number[]): string {
  return lines.length ? ` (line${lines.length === 1 ? '' : 's'} ${lines.join(', ')})` : '';
}

/** Shared CLI and editor text. The JSON report contains the same evidence. */
export function formatConsistency({ groups, excluded }: ConsistencyReport): string {
  const lines = [
    'Configuration consistency (advisory)',
    'Compare at least three peers. Verify differences against the intended design before changing a device.',
  ];
  if (!groups.length) lines.push('No eligible peers.');
  for (const { group, vendor, devices, checks } of groups) {
    lines.push('', `Group ${label(group)} · ${label(vendor)} · ${devices} eligible`);
    for (const check of checks) {
      const { dimension, compared, majority, agreement, outliers, variants, frequencies, unassessed, vtyIssues } = check;
      const name = consistencyLabels[dimension];
      if (majority) {
        const status = outliers.length
          ? `${outliers.length} outlier${outliers.length === 1 ? '' : 's'}`
          : vtyIssues?.length ? 'identical bindings' : 'consistent';
        const confidence = agreement ?? agreementLevel(majority.count, compared);
        const evidence = confidence ? ` · ${confidence} agreement · ${compared}/${devices} comparable` : '';
        lines.push(`  ${name}: majority, ${majority.count}/${compared} agree (${status})${evidence} — ${setting(majority.values, dimension)}`);
      } else {
        const reason = compared < 3 ? 'insufficient evidence' : 'no majority';
        lines.push(`  ${name}: ${reason} (${compared} comparable)`);
      }
      if (vtyIssues?.length) {
        for (const kind of ['missing', 'undefined'] as const) {
          const issues = vtyIssues.filter(issue => issue.kind === kind);
          if (!issues.length) continue;
          const count = new Set(issues.map(issue => issue.deviceId)).size;
          const heading = kind === 'missing' ? 'Missing inbound ACL' : 'Undefined ACL in capture';
          lines.push(`    ${heading} — ${count} device${count === 1 ? '' : 's'}`);
          for (const { deviceId, reason, lines: source } of issues) {
            lines.push(`      ${label(deviceId)}${sourceLines(source)} — ${label(reason)}`);
          }
        }
      }
      for (const variant of implicitAccessSetting(check) ? [] : variants) {
        lines.push(`    Variant ${variant.devices.length}/${compared} — ${setting(variant.values, dimension)}`);
        for (const peer of variant.devices) {
          lines.push(`      ${label(peer.deviceId)}${sourceLines(peer.lines)} — ${setting(variant.values, dimension)}`);
        }
      }
      if (frequencies.length) {
        lines.push('    Individual setting frequencies among comparable peers');
        for (const { value, count } of frequencies) lines.push(`      ${label(displayConsistencyValue(dimension, value))} — ${count}/${compared}`);
      }
      for (const { deviceId, reason, lines: source } of unassessed) {
        lines.push(`    Could not interpret ${label(deviceId)}${sourceLines(source)} — ${label(reason)}`);
      }
    }
  }
  if (excluded.length) {
    lines.push('', 'Excluded from comparison');
    for (const { deviceId, reason } of excluded) lines.push(`  ${label(deviceId)} — ${label(reason)}`);
  }
  return lines.join('\n');
}

export function formatConsistencyPolicy(result: ConsistencyPolicyResult): string {
  const lines = [`Configuration consistency policy · ${result.status} · ${isConsistencyVendor(result.vendor) ? consistencyVendors[result.vendor] : label(result.vendor)}`];
  for (const [dimension, expected] of Object.entries(result.expected)) {
    lines.push(`  Expected ${consistencyLabels[dimension as ConsistencyDimension]} — ${setting(expected, dimension as ConsistencyDimension)}`);
  }
  for (const { group, deviceId, dimension, actual, lines: source } of result.mismatches) {
    lines.push(`  Mismatch in ${label(group)} · ${label(deviceId)}${sourceLines(source)} · ${consistencyLabels[dimension]} — observed ${setting(actual, dimension)}`);
  }
  for (const { group, deviceId, dimension, reason, lines: source } of result.unassessed) {
    const details = [
      group === undefined ? undefined : label(group),
      deviceId === undefined ? undefined : label(deviceId) + sourceLines(source),
      dimension && consistencyLabels[dimension],
    ].filter(Boolean);
    lines.push(`  Unassessed${details.length ? ' · ' + details.join(' · ') : ''} — ${label(reason)}`);
  }
  return lines.join('\n');
}
