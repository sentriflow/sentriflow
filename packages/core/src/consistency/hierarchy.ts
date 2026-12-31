import { validGroupLabel, validMemberPath } from './grouping';
import type { NoticeTemplate } from './notices';
import type { PeerPolicy } from './peer-policy';
import { ConsistencyPolicyError, isRecord, parseExpected, withNoticeTemplates, type ConsistencyPolicy } from './policy';
import { consistencyVendors, isConsistencyVendor, type ConsistencyDimension, type ConsistencyVendor } from './types';

export interface HierarchyMember {
  vendor: ConsistencyVendor;
  site: string;
  role: string;
  path: string;
}

export type HierarchyScope = 'global' | 'vendor' | 'site' | 'role' | 'device';

export type HierarchyPrecedence = 'role-wins' | 'site-wins';
type Expected = ConsistencyPolicy['expected'];

export interface HierarchyRule {
  vendor?: ConsistencyVendor;
  site?: string;
  role?: string;
  path?: string;
  expected: Expected;
  /** These settings cannot be replaced by a later layer. */
  enforced?: ConsistencyDimension[];
}

export interface HierarchyPolicy {
  version: 3;
  noticeTemplates?: NoticeTemplate[];
  /** Role wins by default. Role selectors always include their site. */
  precedence?: HierarchyPrecedence;
  members: HierarchyMember[];
  rules: HierarchyRule[];
}

// Selector depth and evaluation order are independent. Changing precedence
// cannot widen a role to another site or change any inventory assignments.
const scopes: readonly HierarchyScope[] = Object.freeze(['global', 'vendor', 'site', 'role', 'device']);
const siteWins: readonly HierarchyScope[] = Object.freeze(['global', 'vendor', 'role', 'site', 'device']);

export function hierarchyOrder(policy: Pick<HierarchyPolicy, 'precedence'>): readonly HierarchyScope[] {
  return policy.precedence === 'site-wins' ? siteWins : scopes;
}

const selectorKeys = ['vendor', 'site', 'role', 'path'] as const;
type Selector = Pick<HierarchyRule, typeof selectorKeys[number]>;

export function hierarchySelector(member: HierarchyMember, scope: HierarchyScope): Selector {
  const keys = selectorKeys.slice(0, scopes.indexOf(scope));
  return Object.fromEntries(keys.map(key => [key, member[key]]));
}

function selectorKey(selector: Selector): string {
  return JSON.stringify(selectorKeys.filter(key => Object.hasOwn(selector, key)).map(key => selector[key]));
}

export interface HierarchyLayer {
  scope: HierarchyScope;
  /** Eligible declarations, including those superseded by a later layer. */
  expected: Expected;
  /** Authored settings already enforced by an earlier layer. */
  blocked?: Expected;
  /** Authored locks, including any that are themselves blocked. */
  enforced?: ConsistencyDimension[];
}

/** Resolve the layers once per member, preserving blocked values for review and editing. */
export function hierarchyLayerResolver(policy: HierarchyPolicy): (member: HierarchyMember) => HierarchyLayer[] {
  const rules = new Map(policy.rules.map(rule => [selectorKey(rule), rule]));
  const order = hierarchyOrder(policy);
  return member => {
    const locked = new Set<ConsistencyDimension>();
    return order.map(scope => {
      const rule = rules.get(selectorKey(hierarchySelector(member, scope)));
      const layer: HierarchyLayer = { scope, expected: rule?.expected ?? {} };
      if (!rule) return layer;
      for (const dimension of locked) {
        const values = rule.expected[dimension];
        if (values === undefined) continue;
        if (!layer.blocked) {
          layer.blocked = {};
          layer.expected = { ...rule.expected };
        }
        layer.blocked[dimension] = values;
        delete layer.expected[dimension];
      }
      if (rule.enforced) {
        layer.enforced = rule.enforced;
        for (const dimension of rule.enforced) locked.add(dimension);
      }
      return layer;
    });
  };
}

export function hierarchyLayers(policy: HierarchyPolicy, member: HierarchyMember): HierarchyLayer[] {
  return hierarchyLayerResolver(policy)(member);
}

type EffectiveSettings = Partial<Record<ConsistencyDimension, { scope: HierarchyScope; values: string[]; enforced: boolean }>>;

/** Report the winner of each setting, including explicit absence (an empty array). */
export function resolveHierarchySettings(layers: readonly HierarchyLayer[]): EffectiveSettings {
  const settings: EffectiveSettings = {};
  for (const { scope, expected, enforced } of layers) {
    for (const [key, values] of Object.entries(expected)) {
      const dimension = key as ConsistencyDimension;
      settings[dimension] = { scope, values, enforced: enforced?.includes(dimension) ?? false };
    }
  }
  return settings;
}

function only(input: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(input).every(key => keys.includes(key));
}

function parseHierarchy(input: unknown): HierarchyPolicy {
  if (!isRecord(input) || input.version !== 3 || !only(input, ['version', 'members', 'rules', 'precedence', 'noticeTemplates']) ||
      !Array.isArray(input.members) || !input.members.length || !Array.isArray(input.rules)) {
    throw new ConsistencyPolicyError('Hierarchy policy must specify version 3, at least one member and an array of rules');
  }
  let precedence: HierarchyPrecedence | undefined;
  if (Object.hasOwn(input, 'precedence')) {
    if (input.precedence !== 'role-wins' && input.precedence !== 'site-wins') {
      throw new ConsistencyPolicyError('Hierarchy precedence must be role-wins or site-wins');
    }
    precedence = input.precedence;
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
    if (!isRecord(value) || !only(value, [...selectorKeys, 'expected', 'enforced'])) {
      throw new ConsistencyPolicyError('Hierarchy rules support only vendor, site, role, path, expected and enforced keys');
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
    if (!Object.hasOwn(value, 'enforced')) return { ...selector, expected };
    if (selector.path !== undefined) {
      throw new ConsistencyPolicyError('Device rules cannot enforce settings because Device is the final scope');
    }
    if (!Array.isArray(value.enforced) || !value.enforced.length) {
      throw new ConsistencyPolicyError('Hierarchy enforced must be a nonempty array of setting names');
    }
    const enforced = new Set<ConsistencyDimension>();
    for (const dimension of value.enforced) {
      if (typeof dimension !== 'string' || !Object.hasOwn(expected, dimension)) {
        throw new ConsistencyPolicyError('Enforced settings must be declared in the same rule’s expected settings');
      }
      enforced.add(dimension as ConsistencyDimension);
    }
    if (enforced.size !== value.enforced.length) throw new ConsistencyPolicyError('Enforced settings must be unique');
    return { ...selector, expected, enforced: [...enforced] };
  });
  return withNoticeTemplates({ version: 3, ...(precedence && { precedence }), members, rules }, input.noticeTemplates);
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
    const settings = resolveHierarchySettings(layers(member));
    platform.groups[path] = Object.fromEntries(Object.entries(settings).map(([key, setting]) => [key, setting.values]));
  }
  const members = policy.members.map(({ path, site, role }) => ({ path, site, role, peerGroup: path }));
  return { ...policy, grouping: { by: 'inventory', members }, platforms };
}
