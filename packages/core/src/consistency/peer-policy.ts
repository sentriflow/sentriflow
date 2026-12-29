import { analyzeConsistency } from './analyze';
import {
  groupPeers, groupingMethods, validGroupLabel, validHostnamePattern, validMemberPath,
  type GroupingMethod, type PeerGrouping, type PeerMember,
} from './grouping';
import { noticeModeFor } from './notices';
import {
  ConsistencyPolicyError, evaluateConsistencyPolicy, isRecord, parseExpected, parsePlatformDocument,
  readPolicyJson, rejectDuplicateKeys,
  type ConsistencyPolicy, type ConsistencyPolicyMismatch, type ConsistencyPolicyResult,
  type ConsistencyPolicyUnassessed,
} from './policy';
import {
  consistencyVendors, isConsistencyVendor, isNoticeDimension,
  type ConsistencyDevice, type ConsistencyReport, type ConsistencyVendor, type NoticeModes,
} from './types';

type Expected = ConsistencyPolicy['expected'];

export interface PeerPolicy {
  version: 2;
  grouping: PeerGrouping;
  platforms: Partial<Record<ConsistencyVendor, { expected: Expected; groups: Record<string, Expected> }>>;
}

export interface PeerPolicyResult extends PeerPolicy {
  status: ConsistencyPolicyResult['status'];
  mismatches: (ConsistencyPolicyMismatch & { vendor: ConsistencyVendor })[];
  unassessed: (ConsistencyPolicyUnassessed & { vendor?: string })[];
}

function hasOnly(input: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(input).every(key => keys.includes(key));
}

function parseMembers(input: unknown, inventory = false): PeerMember[] {
  if (!Array.isArray(input)) throw new ConsistencyPolicyError('Peer members must be an array');
  const paths = new Set<string>();
  const allowedKeys = ['path', 'peerGroup', 'site', 'role', ...(inventory ? ['deviceId', 'required', 'capturedAt'] : [])];
  return input.map(value => {
    if (!isRecord(value) || !hasOnly(value, allowedKeys) || !validMemberPath(value.path)) {
      throw new ConsistencyPolicyError('Each peer member must have a valid root-relative path');
    }
    const { path } = value;
    if (paths.has(path)) throw new ConsistencyPolicyError('Peer member paths must be unique');
    paths.add(path);
    if ((Object.hasOwn(value, 'deviceId') && !validGroupLabel(value.deviceId)) ||
        (Object.hasOwn(value, 'required') && typeof value.required !== 'boolean') ||
        (Object.hasOwn(value, 'capturedAt') && typeof value.capturedAt !== 'string')) {
      throw new ConsistencyPolicyError('Peer inventory member metadata is invalid');
    }
    const member: PeerMember = { path };
    for (const key of ['peerGroup', 'site', 'role'] as const) {
      if (!Object.hasOwn(value, key)) continue;
      const field = value[key];
      if (!validGroupLabel(field)) throw new ConsistencyPolicyError('Peer member group, site and role must be valid labels');
      member[key] = field;
    }
    return member;
  });
}

/** Parse before selecting fields, so a second membership key cannot replace the first. */
export function parsePeerInventoryJsonText(json: string): unknown {
  const source = json.replace(/^\uFEFF/, '');
  let value: unknown;
  try { value = JSON.parse(source); }
  catch { throw new ConsistencyPolicyError('Inventory is not valid JSON'); }
  try { rejectDuplicateKeys(source); }
  catch { throw new ConsistencyPolicyError('Inventory object keys must be unique'); }
  return value;
}

export function parsePeerInventory(input: unknown): PeerMember[] {
  if (!isRecord(input) || !hasOnly(input, ['devices']) || !Object.hasOwn(input, 'devices')) {
    throw new ConsistencyPolicyError('Peer inventory must be an object with a devices array');
  }
  return parseMembers(input.devices, true);
}

export function parsePeerGrouping(input: unknown): PeerGrouping {
  if (!isRecord(input) || !hasOnly(input, ['by', 'patterns', 'members']) ||
      !Object.hasOwn(input, 'by') || !groupingMethods.includes(input.by as GroupingMethod)) {
    throw new ConsistencyPolicyError('Policy grouping must specify a supported peer grouping method');
  }
  const grouping: PeerGrouping = { by: input.by as GroupingMethod };
  if (Object.hasOwn(input, 'patterns')) {
    if (grouping.by !== 'hostname' || !Array.isArray(input.patterns) || input.patterns.length === 0 || input.patterns.length > 128) {
      throw new ConsistencyPolicyError('Hostname grouping supports between one and 128 hostname patterns');
    }
    const patterns = new Set<string>();
    grouping.patterns = input.patterns.map(value => {
      if (!isRecord(value) || !hasOnly(value, ['pattern', 'group']) ||
          !validHostnamePattern(value.pattern) || !validGroupLabel(value.group)) {
        throw new ConsistencyPolicyError('Each hostname pattern must be a valid glob with a group label');
      }
      const pattern = value.pattern.toLowerCase().replace(/\*+/g, '*');
      if (patterns.has(pattern)) throw new ConsistencyPolicyError('Hostname patterns must be unique');
      patterns.add(pattern);
      return { pattern: value.pattern, group: value.group };
    });
  }
  if (Object.hasOwn(input, 'members')) {
    grouping.members = parseMembers(input.members);
  }
  return grouping;
}

function parsePeerDocument(source: string, input: unknown): PeerPolicy {
  if (!isRecord(input) || !hasOnly(input, ['version', 'grouping', 'platforms']) || input.version !== 2) {
    throw new ConsistencyPolicyError('Peer policy must specify version 2, grouping and platforms');
  }
  rejectDuplicateKeys(source);
  const grouping = parsePeerGrouping(input.grouping);
  if (!isRecord(input.platforms)) throw new ConsistencyPolicyError('Peer policy platforms must be an object');
  const platforms: PeerPolicy['platforms'] = {};
  for (const [vendor, value] of Object.entries(input.platforms)) {
    if (!isConsistencyVendor(vendor)) throw new ConsistencyPolicyError('Peer policy platform must be a supported consistency platform');
    if (!isRecord(value) || !hasOnly(value, ['expected', 'groups'])) {
      throw new ConsistencyPolicyError('Each peer policy platform supports only expected and groups keys');
    }
    const inputExpected = value.expected;
    const expected = !Object.hasOwn(value, 'expected') || (isRecord(inputExpected) && !Object.keys(inputExpected).length)
      ? {} : parseExpected(vendor, inputExpected);
    const groups: Record<string, Expected> = {};
    if (Object.hasOwn(value, 'groups')) {
      if (!isRecord(value.groups)) throw new ConsistencyPolicyError('Peer policy groups must be an object');
      for (const [group, settings] of Object.entries(value.groups)) {
        if (!validGroupLabel(group)) throw new ConsistencyPolicyError('Peer policy group must be a valid label');
        groups[group] = parseExpected(vendor, settings);
      }
    }
    if (!Object.keys(expected).length && !Object.keys(groups).length) {
      throw new ConsistencyPolicyError('Each peer policy platform must specify at least one expected setting');
    }
    platforms[vendor] = { expected, groups };
  }
  return { version: 2, grouping, platforms };
}

export function parsePeerPolicy(json: string): PeerPolicy {
  const { source, document } = readPolicyJson(json);
  return parsePeerDocument(source, document);
}

export function parsePolicyDocument(json: string): ConsistencyPolicy | PeerPolicy {
  const { source, document } = readPolicyJson(json);
  return isRecord(document) && document.version === 2 ? parsePeerDocument(source, document) : parsePlatformDocument(source, document);
}

export function effectivePeerExpected(policy: PeerPolicy, vendor: ConsistencyVendor, group: string): Expected {
  const platform = policy.platforms[vendor];
  const overrides = platform && Object.hasOwn(platform.groups, group) ? platform.groups[group] : undefined;
  return { ...platform?.expected, ...overrides };
}

export function analyzePeerPolicy(
  devices: readonly ConsistencyDevice[],
  policy: PeerPolicy,
  preferences?: (vendor: ConsistencyVendor, group: string) => NoticeModes | undefined,
): ConsistencyReport {
  return analyzeConsistency(groupPeers(devices, policy.grouping), (vendor, group) => {
    if (!isConsistencyVendor(vendor)) return undefined;
    const modes = { ...preferences?.(vendor, group) };
    for (const [dimension, values] of Object.entries(effectivePeerExpected(policy, vendor, group))) {
      if (isNoticeDimension(dimension)) modes[dimension] = values[0] ? noticeModeFor(values[0]) : 'exact';
    }
    return modes;
  });
}

/** Compare each vendor and peer group against its effective expectations. */
export function evaluatePeerPolicy(report: ConsistencyReport, policy: PeerPolicy): PeerPolicyResult {
  const mismatches: PeerPolicyResult['mismatches'] = [];
  const unassessed: PeerPolicyResult['unassessed'] = report.excluded.map(entry => ({ ...entry, lines: [] }));
  const assessed = new Map<ConsistencyVendor, Set<string>>();
  for (const group of report.groups) {
    const { vendor } = group;
    if (!isConsistencyVendor(vendor)) {
      unassessed.push({ group: group.group, vendor, reason: 'group platform is unsupported', lines: [] });
      continue;
    }
    if (group.devices === 0) continue;
    const seen = assessed.get(vendor) ?? new Set<string>();
    seen.add(group.group);
    assessed.set(vendor, seen);
    const expected = effectivePeerExpected(policy, vendor, group.group);
    if (!Object.keys(expected).length) continue;
    const result = evaluateConsistencyPolicy({ groups: [group], excluded: [] }, { version: 1, vendor, expected });
    for (const entry of result.mismatches) mismatches.push({ ...entry, vendor });
    for (const entry of result.unassessed) unassessed.push({ ...entry, vendor });
  }
  for (const vendor of Object.keys(consistencyVendors) as ConsistencyVendor[]) {
    const platform = policy.platforms[vendor];
    if (!platform) continue;
    const seen = assessed.get(vendor);
    if (!seen?.size && Object.keys(platform.expected).length) {
      unassessed.push({ vendor, reason: 'no eligible captures for the expected platform', lines: [] });
    }
    for (const group of Object.keys(platform.groups)) {
      if (!seen?.has(group)) unassessed.push({ group, vendor, reason: 'no eligible captures for the expected peer group', lines: [] });
    }
  }
  const status = unassessed.length ? 'incomplete' : mismatches.length ? 'mismatch' : 'pass';
  return { ...policy, status, mismatches, unassessed };
}
