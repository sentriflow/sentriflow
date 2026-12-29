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

/** Match only hostname characters and the two wildcard operators. */
function matchHostname(hostname: string, pattern: string): boolean {
  let matched = 0;
  let current = 0;
  let star = -1;
  let retry = 0;
  while (matched < hostname.length) {
    if (pattern[current] === '?' || pattern[current] === hostname[matched]) {
      current++;
      matched++;
    } else if (pattern[current] === '*') {
      star = current++;
      retry = matched;
    } else if (star >= 0) {
      current = star + 1;
      matched = ++retry;
    } else {
      return false;
    }
  }
  return /^\**$/.test(pattern.slice(current));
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
        validHostnamePattern(pattern) && matchHostname(safeHostname, pattern.toLowerCase()));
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

/** Suggest a complete grouping with at least two peer cohorts, using metadata alone. */
export function suggestPeerGrouping(devices: readonly ConsistencyDevice[], members?: PeerMember[]): PeerGrouping {
  const counts = new Map<string, number>();
  for (const { deviceId } of devices) counts.set(deviceId, (counts.get(deviceId) ?? 0) + 1);
  const eligible = devices.filter(device =>
    counts.get(device.deviceId) === 1 && !device.excluded && isConsistencyVendor(device.vendor) && device.profile);
  const methods: GroupingMethod[] = ['inventory', 'site-role', 'site', 'role', 'directory', 'hostname'];
  for (const by of methods) {
    const grouping = { by, ...(members ? { members } : {}) };
    const peers = groupPeers(eligible, grouping);
    if (peers.some(peer => peer.excluded) || new Set(peers.map(peer => peer.group)).size < 2) continue;
    const cohorts = new Map<string, number>();
    for (const { vendor, group } of peers) {
      const key = JSON.stringify([vendor, group]);
      cohorts.set(key, (cohorts.get(key) ?? 0) + 1);
    }
    if ([...cohorts.values()].every(count => count >= 2)) return grouping;
  }
  return { by: 'platform', ...(members ? { members } : {}) };
}
