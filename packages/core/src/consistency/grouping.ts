import { isConsistencyVendor, type ConsistencyDevice } from './types';

export type GroupingMethod = 'platform' | 'directory' | 'hostname' | 'site' | 'role' | 'site-role' | 'inventory';

export interface PeerMember {
  path: string;
  peerGroup?: string;
  site?: string;
  role?: string;
}

export interface PeerGrouping {
  by: GroupingMethod;
  patterns?: { pattern: string; group: string }[];
  members?: PeerMember[];
}

export const groupingMethods: readonly GroupingMethod[] = [
  'platform', 'directory', 'hostname', 'site', 'role', 'site-role', 'inventory',
];

// eslint-disable-next-line no-control-regex -- Labels cannot contain terminal control characters.
const unsafeText = /[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/;
const unsafeKeys = new Set(['__proto__', 'constructor', 'prototype']);

export function validGroupLabel(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 512 &&
    value === value.trim() && !unsafeText.test(value) && !unsafeKeys.has(value);
}

export function validMemberPath(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 4096 && !/[:\\]/.test(value) &&
    value.split('/').every(part => validGroupLabel(part) && part !== '.' && part !== '..');
}

export function validHostnamePattern(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9.*?_-]{1,128}$/i.test(value);
}

/** Iterative wildcard matching over characters or whole path segments. */
export function wildcardMatch(
  value: string | string[], pattern: string | string[], wildcard: '*' | '**',
  matches: (part: string, token: string) => boolean,
): boolean {
  let matched = 0;
  let current = 0;
  let star = -1;
  let retry = 0;
  while (matched < value.length) {
    if (pattern[current] === wildcard) {
      star = current++;
      retry = matched;
    } else if (current < pattern.length && matches(value[matched]!, pattern[current]!)) {
      current++;
      matched++;
    } else if (star >= 0) {
      current = star + 1;
      matched = ++retry;
    } else {
      return false;
    }
  }
  while (pattern[current] === wildcard) current++;
  return current === pattern.length;
}

export function matchSegment(value: string, pattern: string): boolean {
  return wildcardMatch(value, pattern, '*', (character, token) => token === '?' || character === token);
}

function groupFor(device: ConsistencyDevice, grouping: PeerGrouping, member?: PeerMember): string | undefined {
  if ((member?.peerGroup !== undefined && device.group !== undefined && member.peerGroup !== device.group) ||
      (member?.site !== undefined && device.site !== undefined && member.site !== device.site) ||
      (member?.role !== undefined && device.role !== undefined && member.role !== device.role)) return undefined;
  const method = grouping.by;
  if (method === 'platform') return 'selection';
  if (method === 'directory') {
    if (!validMemberPath(device.path)) return undefined;
    const parent = device.path.slice(0, Math.max(0, device.path.lastIndexOf('/')));
    return parent || '.';
  }
  if (method === 'inventory') return member ? member.peerGroup : device.group;
  const hostname = device.profile?.hostname?.toLowerCase();
  const safeHostname = hostname && /^[a-z0-9._-]{1,253}$/.test(hostname) ? hostname : undefined;
  if (method === 'hostname') {
    if (!safeHostname) return undefined;
    if (grouping.patterns) {
      const matches = grouping.patterns.filter(({ pattern }) =>
        validHostnamePattern(pattern) && matchSegment(safeHostname, pattern.toLowerCase()));
      return matches.length === 1 ? matches[0]?.group : undefined;
    }
    return /^([a-z0-9]+(?:[._-][a-z0-9]+)*)[._-]\d+$/.exec(safeHostname)?.[1];
  }
  const explicitSite = member ? member.site : device.site;
  const explicitRole = member ? member.role : device.role;
  const inferred = member || explicitSite !== undefined || explicitRole !== undefined
    ? undefined
    : /^([a-z0-9]+)[._-]([a-z0-9]+)[._-]\d+$/.exec(safeHostname ?? '');
  const site = explicitSite ?? inferred?.[1];
  const role = explicitRole ?? inferred?.[2];
  if (method === 'site') return site;
  if (method === 'role') return role;
  const separator = ' · ';
  return validGroupLabel(site) && validGroupLabel(role) && !site.includes(separator) && !role.includes(separator)
    ? `${site}${separator}${role}` : undefined;
}

/** Apply a single peer scope. Configured members form a complete, root-relative selection. */
export function groupPeers(devices: readonly ConsistencyDevice[], grouping: PeerGrouping): ConsistencyDevice[] {
  const members = new Map<string, PeerMember>();
  const duplicateMembers = new Set<string>();
  for (const member of grouping.members ?? []) {
    if (members.has(member.path)) duplicateMembers.add(member.path);
    members.set(member.path, member);
  }
  const seenPaths = new Set<string>();
  const duplicatePaths = new Set<string>();
  const usedIds = new Set<string>();
  for (const { path, deviceId } of devices) {
    usedIds.add(deviceId);
    if (validMemberPath(path)) {
      if (seenPaths.has(path)) duplicatePaths.add(path);
      seenPaths.add(path);
    }
  }
  const grouped = devices.map(device => {
    const copy = { ...device };
    delete copy.group;
    if (copy.excluded) return copy;
    if (!isConsistencyVendor(copy.vendor) || !copy.profile) {
      copy.excluded = 'unsupported platform';
      return copy;
    }
    const path = validMemberPath(copy.path) ? copy.path : undefined;
    const member = path === undefined ? undefined : members.get(path);
    if (grouping.members && (!member || path === undefined || duplicatePaths.has(path) || duplicateMembers.has(path))) {
      copy.excluded = 'capture does not match a unique configured peer member';
      return copy;
    }
    const group = groupFor(device, grouping, member);
    if (!validGroupLabel(group)) {
      copy.excluded = 'capture does not match a unique peer group';
      return copy;
    }
    copy.group = group;
    return copy;
  });
  for (const path of members.keys()) {
    if (seenPaths.has(path)) continue;
    let deviceId = path;
    for (let suffix = 1; usedIds.has(deviceId); suffix++) {
      deviceId = `${path} (missing member ${suffix})`;
    }
    usedIds.add(deviceId);
    grouped.push({ deviceId, path, excluded: 'configured peer member is missing from the captures' });
  }
  return grouped;
}

export interface PeerGroupingComparison {
  by: GroupingMethod;
  /** Each vendor and group combination counts separately. */
  groups: number;
  comparable: number;
  insufficient: number;
  excluded: number;
}

export interface PeerGroupingAdvice {
  suggestion: GroupingMethod;
  comparisons: PeerGroupingComparison[];
}

const recommendationOrder: readonly GroupingMethod[] = ['inventory', 'site-role', 'site', 'role', 'directory', 'hostname'];

/** Compare the available peer scopes using capture metadata and cohort sizes. */
export function comparePeerGroupings(
  devices: readonly ConsistencyDevice[],
  members?: readonly PeerMember[],
  patterns?: readonly NonNullable<PeerGrouping['patterns']>[number][],
): PeerGroupingAdvice {
  const seenIds = new Set<string>();
  const duplicateIds = new Set<string>();
  for (const { deviceId } of devices) {
    if (seenIds.has(deviceId)) duplicateIds.add(deviceId);
    seenIds.add(deviceId);
  }
  const hasUsefulSplit = new Set<GroupingMethod>();
  const configuredMembers = members && [...members];
  const hostnamePatterns = patterns && [...patterns];
  const comparisons = groupingMethods.map(by => {
    const grouped = groupPeers(devices, {
      by,
      members: configuredMembers,
      patterns: by === 'hostname' ? hostnamePatterns : undefined,
    });
    const vendors = new Map<string, Map<string, number>>();
    let excluded = 0;
    for (const { deviceId, group, vendor, excluded: reason } of grouped) {
      if (reason || duplicateIds.has(deviceId) || group === undefined || vendor === undefined) {
        excluded++;
        continue;
      }
      const cohorts = vendors.get(vendor) ?? new Map<string, number>();
      cohorts.set(group, (cohorts.get(group) ?? 0) + 1);
      vendors.set(vendor, cohorts);
    }
    let groups = 0;
    let comparable = 0;
    let insufficient = 0;
    for (const cohorts of vendors.values()) {
      groups += cohorts.size;
      let comparableGroups = 0;
      for (const size of cohorts.values()) {
        if (size >= 3) {
          comparable += size;
          comparableGroups++;
        } else {
          insufficient += size;
        }
      }
      if (comparableGroups > 1) hasUsefulSplit.add(by);
    }
    return { by, groups, comparable, insufficient, excluded };
  });
  const platform = comparisons[0]!;
  const candidates = new Set(comparisons.filter(comparison =>
    comparison.comparable >= platform.comparable &&
    comparison.excluded <= platform.excluded &&
    hasUsefulSplit.has(comparison.by),
  ).map(({ by }) => by));
  return { suggestion: recommendationOrder.find(by => candidates.has(by)) ?? 'platform', comparisons };
}

/** Suggest peer cohorts using metadata alone. */
export function suggestPeerGrouping(devices: readonly ConsistencyDevice[], members?: PeerMember[]): PeerGrouping {
  return { by: comparePeerGroupings(devices, members).suggestion, ...(members ? { members } : {}) };
}
