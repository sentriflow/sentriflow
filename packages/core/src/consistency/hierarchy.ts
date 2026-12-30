import { validGroupLabel, validMemberPath } from './grouping';
import type { PeerPolicy } from './peer-policy';
import { ConsistencyPolicyError, isRecord, parseExpected, type ConsistencyPolicy } from './policy';
import { consistencyVendors, isConsistencyVendor, type ConsistencyVendor } from './types';

export interface HierarchyMember {
  vendor: ConsistencyVendor;
  site: string;
  role: string;
  path: string;
}

export type HierarchyScope = 'global' | 'vendor' | 'site' | 'role' | 'device';

export interface HierarchyRule {
  vendor?: ConsistencyVendor;
  site?: string;
  role?: string;
  path?: string;
  expected: ConsistencyPolicy['expected'];
}

export interface HierarchyPolicy {
  version: 3;
  members: HierarchyMember[];
  rules: HierarchyRule[];
}

const scopes: readonly HierarchyScope[] = ['global', 'vendor', 'site', 'role', 'device'];
const selectorKeys = ['vendor', 'site', 'role', 'path'] as const;
type Selector = Omit<HierarchyRule, 'expected'>;

export function hierarchySelector(member: HierarchyMember, scope: HierarchyScope): Selector {
  const keys = selectorKeys.slice(0, scopes.indexOf(scope));
  return Object.fromEntries(keys.map(key => [key, member[key]]));
}

function selectorKey(selector: Selector): string {
  return JSON.stringify(selectorKeys.filter(key => Object.hasOwn(selector, key)).map(key => selector[key]));
}

/** Resolve every authored level in increasing order of precedence. */
export function hierarchyLayerResolver(policy: HierarchyPolicy): (member: HierarchyMember) => ReturnType<typeof hierarchyLayers> {
  const rules = new Map(policy.rules.map(rule => [selectorKey(rule), rule.expected]));
  return member => scopes.map(scope => ({ scope, expected: rules.get(selectorKey(hierarchySelector(member, scope))) ?? {} }));
}

export function hierarchyLayers(
  policy: HierarchyPolicy, member: HierarchyMember,
): Array<{ scope: HierarchyScope; expected: ConsistencyPolicy['expected'] }> {
  return hierarchyLayerResolver(policy)(member);
}

function only(input: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(input).every(key => keys.includes(key));
}

function parseHierarchy(input: unknown): HierarchyPolicy {
  if (!isRecord(input) || input.version !== 3 || !only(input, ['version', 'members', 'rules']) ||
      !Array.isArray(input.members) || !input.members.length || !Array.isArray(input.rules)) {
    throw new ConsistencyPolicyError('Hierarchy policy must specify version 3, at least one member and an array of rules');
  }
  const paths = new Set<string>();
  const targetVendors = new Map<string, Set<ConsistencyVendor>>();
  const members = Array.from(input.members, (value: unknown): HierarchyMember => {
    if (!isRecord(value) || !only(value, selectorKeys) || typeof value.vendor !== 'string' ||
        !isConsistencyVendor(value.vendor) || !validGroupLabel(value.site) ||
        !validGroupLabel(value.role) || !validMemberPath(value.path)) {
      throw new ConsistencyPolicyError('Each hierarchy member must specify a supported vendor, valid site and role, and root-relative path');
    }
    const { vendor, site, role, path } = value;
    if (paths.has(path)) throw new ConsistencyPolicyError('Hierarchy member paths must be unique');
    paths.add(path);
    const member = { vendor, site, role, path };
    for (const scope of scopes) {
      const key = selectorKey(hierarchySelector(member, scope));
      const vendors = targetVendors.get(key) ?? new Set<ConsistencyVendor>();
      vendors.add(vendor);
      targetVendors.set(key, vendors);
    }
    return member;
  });
  const seen = new Set<string>();
  const rules = Array.from(input.rules, (value: unknown): HierarchyRule => {
    if (!isRecord(value) || !only(value, [...selectorKeys, 'expected'])) {
      throw new ConsistencyPolicyError('Hierarchy rules support only vendor, site, role, path and expected keys');
    }
    const keys = selectorKeys.filter(key => Object.hasOwn(value, key));
    if (keys.some((key, index) => key !== selectorKeys[index]) ||
        keys.some(key => key === 'path' ? !validMemberPath(value[key]) : !validGroupLabel(value[key]))) {
      throw new ConsistencyPolicyError('Hierarchy rule selectors must specify valid fields without skipping a level');
    }
    const selector: Selector = Object.fromEntries(keys.map(key => [key, value[key]]));
    const key = selectorKey(selector);
    const vendors = targetVendors.get(key);
    if (!vendors) throw new ConsistencyPolicyError('Hierarchy rule must target at least one configured member');
    if (seen.has(key)) throw new ConsistencyPolicyError('Hierarchy rule selectors must be unique');
    seen.add(key);
    let expected: ConsistencyPolicy['expected'] = {};
    for (const vendor of vendors) {
      try {
        expected = parseExpected(vendor, value.expected);
      } catch (error) {
        if (keys.length || vendors.size === 1 || !(error instanceof ConsistencyPolicyError)) throw error;
        throw new ConsistencyPolicyError(
          'Global requirement is invalid for ' + consistencyVendors[vendor] +
          '. Choose a value supported by every platform or set separate Vendor requirements. ' + error.message);
      }
    }
    return { ...selector, expected };
  });
  return { version: 3, members, rules };
}

/** Validate the authored structure and compile exact setting sets for each member. */
export function compileHierarchy(input: HierarchyPolicy): PeerPolicy & HierarchyPolicy;
export function compileHierarchy(input: unknown): PeerPolicy & HierarchyPolicy;
export function compileHierarchy(input: unknown): PeerPolicy & HierarchyPolicy {
  const policy = parseHierarchy(input);
  const layers = hierarchyLayerResolver(policy);
  const platforms: PeerPolicy['platforms'] = {};
  for (const member of policy.members) {
    const { vendor, path } = member;
    const platform = platforms[vendor] ??= { expected: {}, groups: {} };
    platform.groups[path] = Object.assign({}, ...layers(member).map(layer => layer.expected));
  }
  const members = policy.members.map(({ path, site, role }) => ({ path, site, role, peerGroup: path }));
  return { ...policy, grouping: { by: 'inventory', members }, platforms };
}
