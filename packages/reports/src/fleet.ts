import { compareConsistencyCheck, consistencySetKey, type ConsistencyPolicy } from '../../core/src/consistency/policy';
import type { GroupingMethod } from '../../core/src/consistency/grouping';
import { effectivePeerExpected, evaluatePeerPolicy, type PeerPolicy } from '../../core/src/consistency/peer-policy';
import { hierarchyLayerResolver, type HierarchyScope, type hierarchyLayers } from '../../core/src/consistency/hierarchy';
import { displayConsistencyValue } from '../../core/src/consistency/notices';
import { randomInt } from 'node:crypto';
import { implicitAccessSetting, consistencyLabels, isConsistencyVendor, type ConsistencyVendor, type ConsistencyReport, type ConsistencyDimension } from '../../core/src/consistency/types';
import type { Audience } from './model';

export interface FleetInput {
  report: ConsistencyReport;
  /** Legacy unscoped expectations are IOS only. */
  expected?: ConsistencyPolicy['expected'];
  expectedByVendor?: Partial<Record<ConsistencyVendor, ConsistencyPolicy['expected']>>;
  peerPolicy?: PeerPolicy;
  groupBy?: GroupingMethod;
  audience: Audience;
  generatedAt?: string;
  skipped?: number;
  discoveryWarnings?: number;
  /** Match the D-numbers used in the assessment without persisting the mapping. */
  deviceAliases?: ReadonlyMap<string, string>;
  paths?: ReadonlyMap<string, string>;
  /** Display labels belong to a captured file. Identity and counts still use deviceId. */
  hostnames?: ReadonlyMap<string, string>;
  inventoryIds?: ReadonlySet<string>;
  policyStatus?: 'pass' | 'mismatch' | 'incomplete';
}

interface Setting {
  group: string;
  setting: string;
}

export interface FleetSummaryRow extends Setting {
  devices: number;
  compared: number;
  unassessed: number;
  status: string;
  majorityCount?: number;
  majority?: string;
  outliers: number;
  expected?: string;
  expectationSource?: 'Platform default' | 'Group override' | Capitalize<HierarchyScope>;
  matches?: number;
  mismatches?: number;
  /** Distinct devices with one or more gaps in this setting. */
  gapDevices: number;
}

export interface FleetSource {
  device: string;
  file: string;
  lines: string;
  inventoryId?: string;
}

export interface FleetVariant extends Setting {
  variant: string;
  members?: FleetSource[];
  observed: string;
  count: number;
  compared: number;
  peerStatus: string;
  policyStatus: string;
  expected?: string;
}

type Evidence = Setting & FleetSource;
export interface FleetException extends Evidence {
  observed: string;
  majority?: string;
  expected?: string;
  peerStatus: string;
  policyStatus: string;
}
export interface FleetGap extends Evidence {
  kind: string;
  reason: string;
}

export interface FleetReport {
  audience: Audience;
  generatedAt: string;
  groups: number;
  devices: number;
  excluded: number;
  skipped: number;
  discoveryWarnings: number;
  hasInventory?: boolean;
  expectedSettings: number;
  grouping?: string;
  groupScopedPolicy?: boolean;
  hierarchyPolicy?: boolean;
  policyStatus: string;
  /** Unique eligible devices, across all settings. */
  outlierDevices: number;
  mismatchDevices: number;
  gapDevices: number;
  summary: FleetSummaryRow[];
  variants: FleetVariant[];
  exceptions: FleetException[];
  gaps: FleetGap[];
}

/** Never assign restricted aliases in the original alphabetical order. */
function shuffled<T>(items: readonly T[]): T[] {
  const copy = items.slice();
  for (let i = copy.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [copy[i], copy[j]] = [copy[j]!, copy[i]!];
  }
  return copy;
}

/** A check is one policy setting on one device. An unrelated gap need not affect the policy. */
export function fleetOverviewNote(fleet: FleetReport): string {
  const totals = 'Fleet counts are separate from rule assessment totals.';
  if (fleet.policyStatus !== 'Incomplete') return totals;
  const checks = fleet.summary.reduce((sum, row) => sum + (row.matches === undefined ? 0 : row.unassessed), 0);
  const reason = checks
    ? checks + (checks === 1 ? ' policy check' : ' policy checks') + ' could not be assessed.'
    : 'Some policy evidence was unavailable.';
  return reason + ' Review fleet coverage. ' + totals;
}

function safeLabel(value: string, fallback: string): string {
  // A device normally carries a relative path or logical inventory ID.
  if (/(?:^|[\s"'(`[{<,;=:])(?:[\\/]|[a-z]:[\\/]|[a-z][a-z0-9+.-]*:\/|(?:~|\.\.)[\\/])|(?:^|[\\/])\.\.(?:[\\/]|$)/i.test(value)) {
    return fallback;
  }
  return value.replace(/[\p{Cc}\u2028-\u202e\u2066-\u2069]/gu, ' ').trim() || fallback;
}

const statusLabels = {
  consistent: 'Unanimous', outliers: 'Majority', 'no-majority': 'No majority', insufficient: 'Insufficient evidence',
} as const;

function valueLabels(report: ConsistencyReport, expectations: ConsistencyPolicy['expected'][], audience: Audience) {
  const labels = new Map<string, string>();
  const key = (dimension: ConsistencyDimension, values: string[]) => dimension + '/' + consistencySetKey(values);
  if (audience === 'anonymised') {
    // A repeated value set must have the same alias across all peer groups in one export.
    const keys = new Set<string>();
    for (const group of report.groups) {
      for (const check of group.checks) {
        for (const variant of check.variants) keys.add(key(check.dimension, variant.values));
      }
    }
    for (const expected of expectations) {
      for (const dimension of Object.keys(consistencyLabels) as ConsistencyDimension[]) {
        const target = expected[dimension];
        if (target) keys.add(key(dimension, target));
      }
    }
    shuffled([...keys]).forEach((id, i) => labels.set(id, 'Set ' + (i + 1)));
  }
  return (dimension: ConsistencyDimension, values: string[]) => {
    if (!values.length) return 'No explicit setting';
    if (audience === 'executive') return 'Configured';
    if (audience === 'anonymised') return labels.get(key(dimension, values))!;
    return values.map(value => displayConsistencyValue(dimension, value)).join(', ');
  };
}

const groupingLabels: Record<GroupingMethod, string> = {
  platform: 'Platform', directory: 'Directory', hostname: 'Hostname',
  site: 'Site', role: 'Role', 'site-role': 'Site and role', inventory: 'Inventory',
};

type Expected = ConsistencyPolicy['expected'];

interface ExpectationScope {
  vendor: string;
  group?: string;
  expected: Expected;
  overrides?: Expected;
  layers?: ReturnType<typeof hierarchyLayers>;
}

function expectationScopes(
  report: ConsistencyReport,
  byVendor: NonNullable<FleetInput['expectedByVendor']>,
  policy?: PeerPolicy,
) {
  const resolveLayers = policy?.version === 3 ? hierarchyLayerResolver(policy) : undefined;
  const members = new Map(policy?.version === 3 ? policy.members.map(member => [member.path, member]) : []);
  const layersFor = (vendor: string, group: string) => {
    const member = members.get(group);
    return member?.vendor === vendor ? resolveLayers?.(member) : undefined;
  };
  const active = new Map(report.groups.map(source => {
    const { vendor, group } = source;
    let expected: Expected | undefined;
    let overrides: Expected | undefined;
    if (isConsistencyVendor(vendor)) {
      expected = policy ? effectivePeerExpected(policy, vendor, group) : byVendor[vendor];
      overrides = policy?.platforms[vendor]?.groups[group];
    }
    return [source, { vendor, group, expected: expected ?? {}, overrides, layers: layersFor(vendor, group) }] as const;
  }));
  const absent: ExpectationScope[] = [];
  if (policy) {
    for (const [vendor, platform] of Object.entries(policy.platforms)) {
      const eligible = new Set(report.groups.filter(group => group.vendor === vendor && group.devices > 0).map(group => group.group));
      for (const [group, overrides] of Object.entries(platform.groups)) {
        if (!eligible.has(group)) {
          absent.push({
            vendor, group, expected: { ...platform.expected, ...overrides }, overrides, layers: layersFor(vendor, group),
          });
        }
      }
      if (!eligible.size && !Object.keys(platform.groups).length) {
        absent.push({ vendor, expected: platform.expected });
      }
    }
  } else {
    for (const [vendor, expected] of Object.entries(byVendor)) {
      if (!report.groups.some(group => group.vendor === vendor && group.devices)) {
        absent.push({ vendor, expected });
      }
    }
  }
  return { active, absent };
}

function expectationSource(scope: ExpectationScope, dimension: ConsistencyDimension): FleetSummaryRow['expectationSource'] {
  const source = scope.layers?.findLast(layer => Object.hasOwn(layer.expected, dimension))?.scope;
  if (source) {
    const labels = { global: 'Global', vendor: 'Vendor', site: 'Site', role: 'Role', device: 'Device' } as const;
    return labels[source];
  }
  return scope.overrides && Object.hasOwn(scope.overrides, dimension) ? 'Group override' : 'Platform default';
}

/** Project a single immutable scan/review snapshot into the two export formats. */
export function buildFleetReport(input: FleetInput): FleetReport {
  const { report, audience, peerPolicy } = input;
  const byVendor = input.expectedByVendor ?? (input.expected ? { 'cisco-ios': input.expected } : {});
  const { active, absent } = expectationScopes(report, byVendor, peerPolicy);
  const expectations = peerPolicy
    ? [...active.values(), ...absent].map(scope => scope.expected)
    : Object.values(byVendor);
  const groupBy = peerPolicy?.grouping.by ?? input.groupBy;
  if (!['internal', 'anonymised', 'executive'].includes(audience)) throw new Error('Invalid fleet report audience.');
  const internal = audience === 'internal';
  const details = audience !== 'executive';
  const collator = new Intl.Collator('en', { numeric: true });
  const summary: FleetSummaryRow[] = [];
  const variants: FleetVariant[] = [];
  const exceptions: FleetException[] = [];
  const gaps: FleetGap[] = [];
  const outliers = new Set<string>();
  const mismatches = new Set<string>();
  const gapDevices = new Set<string>();
  const labelFor = valueLabels(report, expectations, audience);
  const expectedSettings = expectations.reduce((count, sets) => count + Object.values(sets).filter(Array.isArray).length, 0);
  const eligibleIds = new Set<string>();
  const memberIds = new Map(report.groups.map(group => {
    const ids = new Set<string>();
    for (const check of group.checks) {
      for (const variant of check.variants) for (const device of variant.devices) ids.add(device.deviceId);
      for (const id of check.unknown) ids.add(id);
    }
    for (const id of ids) eligibleIds.add(id);
    return [group, ids] as const;
  }));
  const excludedIds = new Set(report.excluded.map(entry => entry.deviceId));
  const ids = new Set([...excludedIds, ...eligibleIds]);
  const hasInventory = internal && !!input.inventoryIds?.size;
  const sources = new Map<string, Omit<FleetSource, 'lines'>>();
  const order = internal ? [...ids] : shuffled([...ids]);
  order.forEach((id, i) => {
    if (!internal) {
      const alias = input.deviceAliases?.get(id);
      const device = alias && /^D[1-9]\d*$/.test(alias) ? alias : 'F' + (i + 1);
      sources.set(id, { device, file: '' });
      return;
    }

    const raw = input.paths?.get(id) ?? id;
    const file = safeLabel(raw, '');
    // Keep only the filename of local absolute paths. Never take a label from a URI.
    const localPath = /^(?:[a-z]:[\\/]|[\\/](?![\\/]))/i.test(raw);
    const leaf = (file || (localPath ? raw : '')).split(/[\\/]/).pop();
    const basename = leaf && safeLabel(leaf, '');
    const hostname = input.hostnames?.get(id);
    const device = (hostname && safeLabel(hostname, '')) || basename || 'Capture ' + (i + 1);
    const inventoryId = input.inventoryIds?.has(id) ? safeLabel(id, '') : undefined;
    // Redacted paths must still distinguish captures that share a hostname.
    sources.set(id, { device, file: file || 'Capture ' + (i + 1), ...(inventoryId ? { inventoryId } : {}) });
  });
  function evidence(id: string, lines: number[]): FleetSource {
    return { ...sources.get(id)!, lines: lines.join(', ') };
  }

  const devices = eligibleIds.size;
  let incomplete = !!report.excluded.length || !!input.discoveryWarnings;
  const groups = internal ? report.groups : shuffled(report.groups);
  for (const [index, source] of groups.entries()) {
    if (!isConsistencyVendor(source.vendor)) incomplete = true;
    const scope = active.get(source)!;
    const alias = 'Group ' + (index + 1);
    const group = internal ? safeLabel(source.group, alias) + ' · ' + safeLabel(source.vendor, 'Platform') : alias;
    for (const check of source.checks) {
      const dimension = check.dimension;
      const setting = consistencyLabels[dimension];
      const base = { group, setting };
      const target = scope.expected[dimension];
      const comparison = compareConsistencyCheck(check, target);
      const label = (values: string[]) => labelFor(dimension, values);
      const majority = check.majority && label(check.majority.values);
      const required = target && label(target);
      const status = check.status === 'outliers' && check.agreement
        ? check.agreement + ' agreement' : statusLabels[check.status];
      const affected = new Set<string>();
      const missingVty = new Set(check.vtyIssues?.filter(issue => issue.kind === 'missing').map(issue => issue.deviceId));
      const gap = (id: string, lines: number[], kind: string, reason: string, generic: string) => {
        affected.add(id);
        gapDevices.add(id);
        if (details) gaps.push({ ...base, ...evidence(id, lines), kind, reason: internal ? reason : generic });
      };
      const peers = check.variants.map((variant, index) => ({ variant, match: comparison?.variantMatches[index] }));
      const ordered = internal ? peers : shuffled(peers).sort((a, b) => b.variant.devices.length - a.variant.devices.length);
      const trackAbsence = target !== undefined || !implicitAccessSetting(check);
      const majorityKey = check.majority && consistencySetKey(check.majority.values);
      for (const [i, { variant, match }] of ordered.entries()) {
        const observed = label(variant.values);
        const outlier = majorityKey !== undefined && consistencySetKey(variant.values) !== majorityKey;
        const mismatch = match === false;
        const peerStatus = check.majority ? (outlier ? 'Outlier' : 'Majority') : status;
        const policyStatus = match === undefined ? 'No expectation' : mismatch ? 'Mismatch' : 'Matches';
        const context = { ...base, observed, peerStatus, policyStatus, expected: required };
        if (details) variants.push({
          ...context, variant: 'Variant ' + (i + 1), count: variant.devices.length, compared: check.compared,
          members: variant.devices.map(({ deviceId, lines }) => evidence(deviceId, lines))
            .sort((a, b) => collator.compare(a.device, b.device)),
        });
        for (const { deviceId, lines } of variant.devices) {
          if (outlier) outliers.add(deviceId);
          if (mismatch) mismatches.add(deviceId);
          if (details && (outlier || mismatch)) {
            exceptions.push({ ...context, ...evidence(deviceId, lines), majority });
          }
          if (trackAbsence && !variant.values.length && !missingVty.has(deviceId)) {
            const reason = target?.length === 0 ? 'No explicit setting, as expected.'
              : 'No explicit setting in the capture. Check whether this is intentional.';
            gap(deviceId, [], 'No explicit setting', reason, reason);
          }
        }
      }
      for (const issue of check.vtyIssues ?? []) {
        const missing = issue.kind === 'missing';
        gap(issue.deviceId, issue.lines, missing ? 'Missing inbound ACL' : 'Undefined ACL', issue.reason,
          missing ? 'A VTY range lacks an inbound binding.' : 'A referenced ACL is absent from the capture.');
      }
      for (const issue of check.unassessed) {
        gap(issue.deviceId, issue.lines, 'Unassessed', issue.reason, 'Could not reliably interpret this setting.');
      }
      if (target && check.unassessed.length) incomplete = true;
      summary.push({
        ...base, devices: source.devices, compared: check.compared, unassessed: check.unassessed.length,
        status, majorityCount: check.majority?.count, majority, outliers: check.outliers.length,
        expected: required,
        ...(peerPolicy && target !== undefined ? { expectationSource: expectationSource(scope, dimension) } : {}),
        matches: comparison?.matches,
        mismatches: comparison?.mismatches, gapDevices: affected.size,
      });
    }
    for (const dimension of Object.keys(consistencyLabels) as ConsistencyDimension[]) {
      const target = scope.expected[dimension];
      if (!target || source.checks.some(check => check.dimension === dimension)) continue;
      incomplete = true;
      const setting = consistencyLabels[dimension];
      summary.push({
        group, setting, devices: source.devices, compared: 0, unassessed: source.devices,
        status: 'Insufficient evidence', outliers: 0, gapDevices: source.devices,
        expected: labelFor(dimension, target), matches: 0, mismatches: 0,
        ...(peerPolicy ? { expectationSource: expectationSource(scope, dimension) } : {}),
      });
      for (const id of memberIds.get(source)!) {
        gapDevices.add(id);
        if (details) gaps.push({
          group, setting, ...evidence(id, []), kind: 'Unassessed', reason: 'This setting was not checked.',
        });
      }
    }
  }
  const absentGroups = internal ? absent : shuffled(absent);
  for (const [index, scope] of absentGroups.entries()) {
    if (!Object.values(scope.expected).some(Array.isArray)) continue;
    incomplete = true;
    const alias = 'No eligible group' + (absentGroups.length > 1 ? ' ' + (index + 1) : '');
    const description = scope.group ? safeLabel(scope.group, alias) + ' (no eligible captures)' : alias;
    const group = internal ? description + ' · ' + safeLabel(scope.vendor, 'Platform') : alias;
    for (const dimension of Object.keys(consistencyLabels) as ConsistencyDimension[]) {
      const target = scope.expected[dimension];
      if (!target) continue;
      summary.push({
        group, setting: consistencyLabels[dimension], devices: 0, compared: 0,
        unassessed: 0, status: 'Insufficient evidence', outliers: 0, gapDevices: 0,
        expected: labelFor(dimension, target), matches: 0, mismatches: 0,
        ...(peerPolicy ? { expectationSource: expectationSource(scope, dimension) } : {}),
      });
    }
  }
  if (details) {
    for (const { deviceId, reason } of report.excluded) {
      gaps.push({ group: 'Outside comparison', setting: 'All settings', ...evidence(deviceId, []),
        kind: 'Excluded', reason: internal ? reason : 'Capture excluded from peer comparisons.' });
    }
    // Match the exported device label, never the underlying path, in restricted output.
    const byDevice = (a: Evidence, b: Evidence) =>
      collator.compare(a.device, b.device) || collator.compare(a.setting, b.setting);
    exceptions.sort(byDevice);
    gaps.sort(byDevice);
  }
  const hierarchyPolicy = peerPolicy?.version === 3;
  const result = input.discoveryWarnings ? 'incomplete' : input.policyStatus ?? (peerPolicy && (expectedSettings || hierarchyPolicy)
    ? evaluatePeerPolicy(report, peerPolicy).status
    : incomplete || !devices ? 'incomplete' : mismatches.size ? 'mismatch' : 'pass');
  const policyStatus = expectedSettings || hierarchyPolicy
    ? { incomplete: 'Incomplete', mismatch: 'Mismatch', pass: 'Matches' }[result] : 'No expectations';
  return {
    audience, generatedAt: input.generatedAt ?? new Date().toISOString(), groups: groups.length, devices,
    excluded: excludedIds.size, skipped: input.skipped ?? 0, discoveryWarnings: input.discoveryWarnings ?? 0,
    ...(hasInventory ? { hasInventory } : {}),
    ...(groupBy ? { grouping: peerPolicy?.version === 3 ? 'Policy members' : groupingLabels[groupBy] } : {}),
    ...(peerPolicy && expectedSettings ? { groupScopedPolicy: true } : {}),
    ...(hierarchyPolicy ? { hierarchyPolicy: true } : {}),
    expectedSettings, policyStatus, outlierDevices: outliers.size, mismatchDevices: mismatches.size,
    gapDevices: gapDevices.size, summary, variants, exceptions, gaps,
  };
}
