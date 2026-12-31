import { fortiosEndpointLimits } from './fortios';
import { hierarchyLayerResolver, hierarchySelector, resolveHierarchySettings, type HierarchyPolicy, type HierarchyScope } from './hierarchy';
import { noticeModeFor } from './notices';
import { effectivePeerExpected, type PeerPolicy } from './peer-policy';
import { checkPolicyRow, ConsistencyPolicyError, parseExpected, PolicyScopeConflict, sameConsistencyValues, withNoticeTemplates, type ConsistencyPolicy } from './policy';
import {
  consistencyDimensions, consistencyLabels, consistencyVendors, isConsistencyVendor, isNoticeDimension,
  type ConsistencyCheck, type ConsistencyDimension, type ConsistencyGroup, type ConsistencyReport, type ConsistencyVendor,
} from './types';
import { lastSupportedVty } from './vty-issues';

export interface PolicyDiagnostic {
  severity: 'error' | 'warning';
  code: string;
  message: string;
  vendor?: ConsistencyVendor;
  group?: string;
  site?: string;
  role?: string;
  dimension?: ConsistencyDimension;
  hierarchyScope?: HierarchyScope;
  /** Affected peer group inherits this requirement from its platform default. */
  inherited?: boolean;
  /** Number of affected captures, never a count of source lines or declarations. */
  count?: number;
}

type Expected = ConsistencyPolicy['expected'];
type Scope = Pick<PolicyDiagnostic, 'group' | 'inherited' | 'hierarchyScope'> & { vendor: ConsistencyVendor };

function fortiosAdvisory(dimension: ConsistencyDimension, values: string[]): Pick<PolicyDiagnostic, 'code' | 'message'> | undefined {
  const { ipv4, ipv6, syslog } = fortiosEndpointLimits;
  if (dimension === 'dns') {
    const count6 = values.filter(value => value.includes(':')).length;
    if (count6 > ipv6 || values.length - count6 > ipv4) {
      return { code: 'capture-limit',
        message: `SentriFlow can compare up to ${ipv4} IPv4 and ${ipv6} IPv6 DNS servers per FortiOS capture. Review this set.` };
    }
  }
  if (dimension === 'syslog' && values.length > syslog) {
    return { code: 'capture-limit',
      message: `SentriFlow can compare up to ${syslog} syslog destinations per FortiOS capture. Review this set.` };
  }
  if (dimension === 'sshCiphers' || dimension === 'sshMacs') {
    // Both declarations can be captured. Their effect depends on device software.
    const cipher = dimension === 'sshCiphers';
    const disabled = cipher ? 'server cbc disabled' : 'server hmac-md5 disabled';
    const legacy = cipher ? /-cbc(?:@|$)/ : /^hmac-md5(?:-|@|$)/;
    if (values.includes(disabled) && values.some(value => value !== disabled && value.split(' ').some(name => legacy.test(name)))) {
      return { code: 'ssh-toggle',
        message: 'The SSH list includes an algorithm that a separate control disables. Check the intended combination.' };
    }
  }
  return undefined;
}

function routerosConflict(login: string[] | undefined, groups: string[] | undefined): string | undefined {
  if (!Array.isArray(groups) || (login !== undefined && (!Array.isArray(login) || login.length > 1))) return undefined;
  const local = groups.includes('local group');
  const radius = groups.includes('radius group');
  if (login?.[0] === 'local' && radius) {
    return 'Local-only login conflicts with RADIUS group authorization. Choose Local then RADIUS or require only the local group.';
  }
  if (login?.[0] === 'local then radius' && (!local || !radius)) {
    return 'Local then RADIUS requires both local and RADIUS groups. Add the missing groups or change the login order.';
  }
  if (login?.length === 0 && (local || radius)) {
    return 'Group authorization requires an explicit login order. Choose a login order or remove the local and RADIUS groups.';
  }
  if (radius && !local) return 'RADIUS group authorization also requires the local group. Add the local group.';
  if (login?.[0] === 'local' && !local) return 'Local-only login requires the local group. Add it or change the login order.';
  return undefined;
}

function validateSettings(
  out: PolicyDiagnostic[], scope: Scope, settings: Expected, defaults?: Expected,
): void {
  const { vendor } = scope;
  const supported = consistencyDimensions(vendor);
  for (const [key, values] of Object.entries(settings)) {
    const dimension = key as ConsistencyDimension;
    if (!supported.includes(dimension)) {
      out.push({ ...scope, ...(Object.hasOwn(consistencyLabels, key) && { dimension }),
        severity: 'error', code: 'unsupported-setting', message: 'Choose a setting supported by this platform.' });
      continue;
    }

    // Keep structural parsing independent of conflicts so an imported policy can be repaired.
    // A file may contain more values than the interactive editor's input limit.
    const field = { ...scope, dimension };
    try {
      parseExpected(vendor, { [dimension]: values });
      const scopes = new Map<string, string>();
      values.forEach((value, index) => checkPolicyRow(vendor, dimension, value, scopes, index + 1));
    } catch (error) {
      if (!(error instanceof ConsistencyPolicyError)) throw error;
      const code = error instanceof PolicyScopeConflict ? 'conflict' : 'invalid-setting';
      out.push({ ...field, severity: 'error', code, message: error.message });
      continue;
    }
    const inherited = defaults?.[dimension];
    if (inherited && sameConsistencyValues(inherited, values)) {
      out.push({ ...field, severity: 'warning', code: 'redundant-override',
        message: 'This override matches the platform default. Remove it to inherit future changes.' });
    }
    if (vendor === 'fortinet-fortigate') {
      const warning = fortiosAdvisory(dimension, values);
      if (warning) out.push({ ...field, severity: 'warning', ...warning });
    }
  }

  if (!scope.hierarchyScope) validateRouterOS(out, scope, settings, defaults);
}

function validateRouterOS(out: PolicyDiagnostic[], scope: Scope, settings: Expected, defaults?: Expected): void {
  const { vendor } = scope;
  // RouterOS derives both settings from use-radius. Check the effective values, including
  // inherited ones, only in scopes that declare at least one of the two settings.
  if (vendor !== 'mikrotik-routeros' || (!settings.aaaAuthentication && !settings.aaaAuthorization)) return;
  const login = settings.aaaAuthentication ?? defaults?.aaaAuthentication;
  const groups = settings.aaaAuthorization ?? defaults?.aaaAuthorization;
  const message = routerosConflict(login, groups);
  if (message) {
    out.push({ ...scope, dimension: settings.aaaAuthorization ? 'aaaAuthorization' : 'aaaAuthentication',
      severity: 'error', code: 'conflict', message });
  }
}

function captures(count: number): string {
  return `${count} capture${count === 1 ? '' : 's'}`;
}

function vtyLines(range: string | undefined): number[] {
  if (!range || !/^\d{1,2}(?:-\d{1,2})?$/.test(range)) return [];
  const [first, last = first] = range.split('-').map(Number);
  if (first === undefined || last === undefined || first < 0 || last > lastSupportedVty || first > last) return [];
  return Array.from({ length: last - first + 1 }, (_, i) => first + i);
}

function validateVty(
  out: PolicyDiagnostic[], scope: Scope, check: ConsistencyCheck, expected: string[],
): void {
  // Use observed VTYs only. No assumption about platform line counts, or which families are enabled.
  const covered = new Set(expected.flatMap(binding => vtyLines(binding.split(' ')[1])));
  const uncovered = (range?: string) => vtyLines(range).some(line => !covered.has(line));
  const gaps = new Set<string>();
  const undefinedAcls = new Set<string>();
  for (const { values, devices } of check.variants) {
    if (values.some(binding => uncovered(binding.split(' ')[1]))) {
      for (const device of devices) gaps.add(device.deviceId);
    }
  }
  for (const issue of check.vtyIssues ?? []) {
    if (issue.kind === 'undefined') undefinedAcls.add(issue.deviceId);
    if (uncovered(issue.range)) gaps.add(issue.deviceId);
  }
  const field = { ...scope, dimension: check.dimension, severity: 'warning' as const };
  if (gaps.size) out.push({ ...field, code: 'vty-gap', count: gaps.size,
    message: `The policy omits observed VTY lines in ${captures(gaps.size)}. Check the required ranges.` });
  if (undefinedAcls.size) out.push({ ...field, code: 'vty-undefined', count: undefinedAcls.size,
    message: `An inbound VTY ACL is referenced without a definition in ${captures(undefinedAcls.size)}. Check the ACL definitions.` });
}

function validateCoverage(
  out: PolicyDiagnostic[], vendor: ConsistencyVendor, source: ConsistencyGroup, expected: Expected, overrides?: Expected, origins?: Map<ConsistencyDimension, HierarchyScope>,
): void {
  for (const [key, values] of Object.entries(expected)) {
    const dimension = key as ConsistencyDimension;
    if (!Object.hasOwn(consistencyLabels, dimension) || !Array.isArray(values) ||
        !values.every(value => typeof value === 'string')) continue;
    const hierarchyScope = origins?.get(dimension);
    const inherited = hierarchyScope ? hierarchyScope !== 'device' : overrides && !Object.hasOwn(overrides, dimension);
    const scope = { vendor, group: source.group, ...(hierarchyScope && { hierarchyScope }), ...(inherited && { inherited: true }) };
    const check = source.checks.find(entry => entry.dimension === dimension);
    const wrongMode = check && isNoticeDimension(dimension) && values.length && noticeModeFor(values[0]!) !== check.noticeMode;
    const count = source.devices - (wrongMode ? 0 : check?.compared ?? 0);
    if (count > 0) {
      const action = wrongMode ? 'Run the comparison with the policy banner mode.' : 'Check capture coverage and syntax.';
      out.push({ ...scope, dimension, severity: 'warning', code: 'unassessed', count,
        message: `This requirement could not be assessed in ${captures(count)}. ${action}` });
    }
    if (dimension === 'managementAcl' && check && values.length) validateVty(out, scope, check, values);
  }
}

interface DeclarationReach {
  target: Pick<PolicyDiagnostic, 'vendor' | 'site' | 'role' | 'group' | 'hierarchyScope' | 'dimension'>;
  first: Scope;
  members: number;
  effective: number;
  blocked: number;
  enforcedBy?: HierarchyScope;
  redundant: boolean;
}

function validateHierarchy(
  out: PolicyDiagnostic[], document: HierarchyPolicy, report?: ConsistencyReport,
): void {
  const resolve = hierarchyLayerResolver(document);
  const groups = new Map(report?.groups.map(group => [JSON.stringify([group.vendor, group.group]), group]));
  const checked = new Set<string>();
  const contexts = new Set<string>();
  // Count the inventory independently of the captures. With Site evaluated
  // after Role, the same declaration can inherit different values or locks.
  const declarations = new Map<string, DeclarationReach>();
  for (const member of document.members) {
    const { vendor, path: group } = member;
    const layers = resolve(member);
    const winners = resolveHierarchySettings(layers);
    const expected: Expected = {};
    const origins = new Map<ConsistencyDimension, HierarchyScope>();
    for (const { scope: hierarchyScope, expected: settings, enforced, blocked } of layers) {
      const authored = blocked ? { ...settings, ...blocked } : settings;
      const keys = Object.keys(authored) as ConsistencyDimension[];
      if (!keys.length) continue;
      const target = hierarchySelector(member, hierarchyScope);
      const path = JSON.stringify(target);
      const selector = vendor + path;
      const scope = { vendor, group, hierarchyScope };
      if (!checked.has(selector)) {
        checked.add(selector);
        // Check every authored value even if inactive. Inter-setting checks
        // below use only the eligible settings in each distinct context.
        validateSettings(out, scope, authored);
      }
      if (vendor === 'mikrotik-routeros') {
        const context = hierarchyScope === 'site' && document.precedence === 'site-wins'
          ? JSON.stringify([selector, member.role]) : selector;
        if (!contexts.has(context)) {
          contexts.add(context);
          validateRouterOS(out, scope, settings, expected);
        }
      }
      for (const dimension of keys) {
        const id = path + dimension;
        const declaration: DeclarationReach = declarations.get(id) ?? {
          target: { ...(target.path ? { vendor, group } : target), hierarchyScope, dimension },
          first: scope, members: 0, effective: 0, blocked: 0, redundant: true,
        };
        declaration.members++;
        const winner = winners[dimension]!;
        if (winner.scope === hierarchyScope) declaration.effective++;
        if (blocked?.[dimension]) {
          declaration.blocked++;
          declaration.enforcedBy = winner.scope;
        }
        const inherited = expected[dimension];
        if (!inherited || blocked?.[dimension] || enforced?.includes(dimension) ||
            !sameConsistencyValues(inherited, authored[dimension]!)) declaration.redundant = false;
        declarations.set(id, declaration);
        origins.set(dimension, winner.scope);
      }
      Object.assign(expected, settings);
    }
    if (!report) continue;
    const source = groups.get(JSON.stringify([vendor, group]));
    if (source?.devices === 1) validateCoverage(out, vendor, source, expected, undefined, origins);
    else out.push({ vendor, group, hierarchyScope: 'device', severity: 'warning', code: 'no-target-group',
      message: 'No eligible capture matches this hierarchy member. Check the selection and capture metadata.' });
  }
  for (const { redundant, first, target } of declarations.values()) {
    if (redundant) out.push({ ...first, dimension: target.dimension, code: 'redundant-override', severity: 'warning',
      message: 'This override matches the inherited requirement. Remove it to inherit future changes.' });
  }
  for (const { target, members, effective, blocked, enforcedBy } of declarations.values()) {
    const devices = members === 1 ? 'device' : 'devices';
    if (enforcedBy) {
      const label = enforcedBy[0]!.toUpperCase() + enforcedBy.slice(1);
      out.push({ ...target, code: 'enforced-override', severity: 'warning',
        message: `${label} enforces this setting for ${blocked} of ${members} inventory ${devices}. ` +
          `This saved requirement applies to ${effective} of ${members}. Review the enforcing rule to change it.` });
    } else if (!effective) {
      out.push({ ...target, code: 'fully-overridden', severity: 'warning',
        message: `This requirement applies to 0 of ${members} inventory ${devices}. ` +
          'Later rules take precedence. Review their overrides to enable inheritance.' });
    }
  }
}

/**
 * Check a parsed policy or draft, optionally against a report built with its grouping and banner modes.
 * Diagnostics describe requirements and coverage. Actual device mismatches belong to policy evaluation.
 */
export function validatePolicy(document: ConsistencyPolicy | PeerPolicy, report?: ConsistencyReport): PolicyDiagnostic[] {
  const out: PolicyDiagnostic[] = [];
  try {
    withNoticeTemplates(document, document.noticeTemplates);
  } catch (error) {
    if (!(error instanceof ConsistencyPolicyError)) throw error;
    out.push({ severity: 'error', code: 'invalid-notice-template', message: error.message });
  }
  if (document.version === 3) {
    validateHierarchy(out, document, report);
    addExcludedDiagnostic(out, report);
    return out;
  }
  const platforms: PeerPolicy['platforms'] = document.version === 1
    ? { [document.vendor]: { expected: document.expected, groups: {} } }
    : document.platforms;
  for (const [vendor, { expected, groups }] of Object.entries(platforms)) {
    if (!isConsistencyVendor(vendor)) {
      out.push({ severity: 'error', code: 'unsupported-platform', message: 'Choose a supported consistency platform.' });
      continue;
    }
    validateSettings(out, { vendor }, expected);
    const eligible = report?.groups.filter(group => group.vendor === vendor && group.devices > 0);
    const seen = new Set(eligible?.map(group => group.group));
    if (eligible && !seen.size && Object.keys(expected).length) {
      out.push({ vendor, severity: 'warning', code: 'no-target-platform',
        message: 'No eligible captures match this platform. Check the selection.' });
    }
    for (const [group, settings] of Object.entries(groups)) {
      validateSettings(out, { vendor, group }, settings, expected);
      if (eligible && !seen.has(group)) {
        out.push({ vendor, group, severity: 'warning', code: 'no-target-group',
          message: 'No eligible captures match this group on this platform. Check the grouping and selection.' });
      }
    }
    for (const source of eligible ?? []) {
      const effective = document.version === 1 ? expected : effectivePeerExpected(document, vendor, source.group);
      const overrides = Object.hasOwn(groups, source.group) ? groups[source.group] : {};
      validateCoverage(out, vendor, source, effective, document.version === 2 ? overrides : undefined);
    }
  }
  addExcludedDiagnostic(out, report);
  return out;
}

function addExcludedDiagnostic(out: PolicyDiagnostic[], report?: ConsistencyReport): void {
  const count = report?.excluded.length ?? 0;
  if (count) out.push({ severity: 'warning', code: 'excluded-captures', count,
    message: `The report excludes ${captures(count)}. Check the selection and capture status.` });
}

/** Reject invalid requirements at application boundaries, leaving warnings advisory. */
export function assertValidPolicy(document: ConsistencyPolicy | PeerPolicy): void {
  const issue = validatePolicy(document).find(entry => entry.severity === 'error');
  if (!issue) return;
  const scope = [
    issue.vendor && consistencyVendors[issue.vendor],
    issue.group && JSON.stringify(issue.group),
    issue.hierarchyScope,
    issue.dimension && consistencyLabels[issue.dimension],
  ].filter(Boolean).join(' / ');
  throw new ConsistencyPolicyError(scope ? `${scope} — ${issue.message}` : issue.message);
}
