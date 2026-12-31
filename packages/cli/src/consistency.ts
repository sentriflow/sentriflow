import { readFile } from 'node:fs/promises';
import { relative, sep } from 'node:path';
import {
  analyzeConsistency,
  analyzePeerPolicy,
  comparePeerGroupings,
  consistencyLabels,
  validatePolicy,
  displayConsistencyValue,
  evaluatePeerPolicy,
  groupPeers,
  hierarchyLayerResolver,
  hierarchyOrder,
  resolveHierarchySettings,
  expectedNoticeModes,
  type NoticePreferences,
  ConsistencyPolicyError,
  evaluateConsistencyPolicy,
  MAX_CONFIG_SIZE,
  parsePolicyDocument,
  type ConsistencyDevice,
  type ConsistencyPolicy,
  type ConsistencyPolicyResult,
  type ConsistencyReport,
  type ConsistencyDimension,
  type GroupingMethod,
  type PeerGroupingAdvice,
  type PeerMember,
  type PeerPolicy,
  type PeerPolicyResult,
  type PolicyImpact,
} from '@sentriflow/core';
import {
  hasHierarchyControls, hierarchyCoverage, hierarchyCoverageText, hierarchyLabels, hierarchyOrderLabel, hierarchyPassLabel,
} from '../../reports/src/hierarchy-coverage';
import { redactPaths } from './errorText';
import { validateInputFilePath } from './security/pathValidator';
import { InventoryError, worstOutcomes, type InventoryDevice, type ScannedInventory } from './scanInventory';
import type { FileResults } from './sarif';

export type PolicyDocument = ConsistencyPolicy | PeerPolicy;
export type PolicyResult = ConsistencyPolicyResult | PeerPolicyResult;

const groupingMethods: readonly GroupingMethod[] = ['platform', 'directory', 'hostname', 'site', 'role', 'site-role', 'inventory'];

export function parsePeerGrouping(value: string): GroupingMethod {
  const by = groupingMethods.find(method => method === value);
  if (!by) throw new InventoryError('--peer-group-by must be one of ' + groupingMethods.join(', '));
  return by;
}

export function resolvePeerGrouping(explicit: GroupingMethod | undefined, policy: PolicyDocument | undefined): GroupingMethod | undefined {
  if (!policy || policy.version === 1) return explicit;
  if (explicit !== undefined && explicit !== policy.grouping.by) {
    throw new ConsistencyPolicyError(`--peer-group-by conflicts with the version ${policy.version} policy grouping`);
  }
  return policy.grouping.by;
}

function peer(
  deviceId: string, path: string, file: FileResults | undefined, excluded?: string,
  group?: string, site?: string, role?: string,
): ConsistencyDevice {
  return {
    deviceId, path, group, site, role,
    vendor: file?.vendor?.id,
    profile: file?.consistencyProfile,
    excluded: excluded ?? file?.consistencyExclusion,
  };
}

/** Keep canonical capture identity independent of its display label in reports. */
export function directoryCaptureId(root: string, filePath: string): string {
  return relative(root, filePath).split(sep).join('/');
}

/** Use one vote per canonical capture, or the inventory's resolved logical device. */
export function directoryConsistency(
  files: readonly FileResults[],
  root: string,
  inventory?: ScannedInventory,
  policy?: PolicyDocument,
  groupBy?: GroupingMethod,
  hierarchyPaths?: ReadonlyMap<string, string>,
  members?: PeerMember[],
): ConsistencyReport {
  const legacyInventoryGrouping = groupBy === undefined && (!policy || policy.version === 1);
  const devices = directoryPeers(files, root, inventory, legacyInventoryGrouping, hierarchyPaths);
  if (policy && policy.version !== 1) return analyzePeerPolicy(devices, policy);
  const preferences: NoticePreferences = policy ? { [policy.vendor]: expectedNoticeModes(policy.expected) } : {};
  return analyzeConsistency(groupBy ? groupPeers(devices, { by: groupBy, members }) : devices, preferences);
}

export function directoryGroupingAdvice(
  files: readonly FileResults[], root: string, inventory?: ScannedInventory, policy?: PolicyDocument,
  hierarchyPaths?: ReadonlyMap<string, string>,
  members?: PeerMember[],
): PeerGroupingAdvice {
  const captures = directoryPeers(files, root, inventory, false, hierarchyPaths);
  const devices = policy?.version === 3 ? captures.map(device => ({ ...device, group: undefined })) : captures;
  const grouping = policy && policy.version !== 1 ? policy.grouping : undefined;
  return comparePeerGroupings(devices, members ?? grouping?.members, grouping?.patterns);
}

export function formatDirectoryGroupingAdvice({ suggestion, comparisons }: PeerGroupingAdvice): string {
  return [
    `Peer grouping suggestion · ${suggestion} · based on capture metadata`,
    ...comparisons.map(({ by, groups, comparable, insufficient, excluded }) =>
      `  ${by} · ${groups} group${groups === 1 ? '' : 's'} · ${comparable} comparable · ${insufficient} in groups below three · ${excluded} excluded`),
  ].join('\n');
}

function directoryPeers(
  files: readonly FileResults[], root: string, inventory: ScannedInventory | undefined, legacyInventoryGrouping: boolean,
  hierarchyPaths?: ReadonlyMap<string, string>,
): ConsistencyDevice[] {
  if (!inventory) {
    return [...worstOutcomes(files).values()].map(({ file, state }) => {
      const path = hierarchyPaths?.get(file.filePath) ?? directoryCaptureId(root, file.filePath);
      return peer(path, path, file, state === 'scanned' ? undefined : state);
    });
  }
  const { coverage: { devices }, filesByPath } = inventory;
  const grouped = legacyInventoryGrouping && devices.some(({ peerGroup }) => peerGroup !== undefined);
  // Unexpected paths are already listed in inventory coverage. Never give them a vote.
  return devices.map(({ deviceId, path, state, freshness, peerGroup, site, role }) => {
    const reason = state !== 'scanned' ? state
      : freshness && freshness !== 'fresh' ? `capture time ${freshness}`
      : grouped && !peerGroup ? 'no peer group assigned'
      : undefined;
    return peer(deviceId, path, filesByPath.get(path), reason, peerGroup, site, role);
  });
}

/** Read the gate before Commander can consume it as another option's value. */
export function readConsistencyPolicyArgument(args: readonly string[]): string | undefined {
  return readUniqueOption(args, '--consistency-policy', duplicate => new ConsistencyPolicyError(
    duplicate ? 'Provide the policy file only once' : 'Provide a policy file path',
  ));
}

export function readValidationArgument(args: readonly string[]): string | undefined {
  return readUniqueOption(args, '--validate-policy', duplicate => new InventoryError(
    duplicate ? 'Provide --validate-policy only once' : 'Provide a file path for --validate-policy',
  ));
}

export function readPeerGroupArgument(args: readonly string[]): string | undefined {
  return readUniqueOption(args, '--peer-group-by', duplicate => new InventoryError(
    duplicate ? 'Provide --peer-group-by only once' : 'Provide a method for --peer-group-by',
  ));
}

export function readUniqueOption(
  args: readonly string[], flag: string, error: (duplicate: boolean) => Error,
): string | undefined {
  let path: string | undefined;
  for (const [index, arg] of args.entries()) {
    if (arg === '--') break;
    const equals = arg.startsWith(flag + '=');
    if (arg !== flag && !equals) continue;
    if (path !== undefined) throw error(true);
    const value = equals ? arg.slice(flag.length + 1) : args[index + 1];
    if (!value?.trim() || (!equals && value.startsWith('-'))) {
      throw error(false);
    }
    path = value;
  }
  return path;
}

export function resolveConsistencyPolicyArgument(raw: string | undefined, parsed: string | undefined): string | undefined {
  if (raw !== parsed) throw new ConsistencyPolicyError('Provide --consistency-policy as a standalone option');
  return raw;
}

export async function loadConsistencyPolicy(
  path: string,
  allowedBaseDirs?: string[],
): Promise<PolicyDocument> {
  const validation = validateInputFilePath(path, MAX_CONFIG_SIZE, allowedBaseDirs);
  if (!validation.valid || !validation.canonicalPath) {
    throw new ConsistencyPolicyError(redactPaths(validation.error ?? 'Invalid policy path'));
  }
  let json: string;
  try {
    const bytes = await readFile(validation.canonicalPath);
    json = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ConsistencyPolicyError('Cannot read policy as UTF-8 JSON');
  }
  // Parsing verifies optional wording. Keep it out of scan state, workers and all output formats.
  const { noticeTemplates: _private, ...document } = parsePolicyDocument(json);
  return document;
}

export function policyChecks(document: PolicyDocument, report?: ConsistencyReport) {
  const diagnostics = validatePolicy(document, report);
  const errors = diagnostics.filter(item => item.severity === 'error').length;
  return { valid: errors === 0, errors, warnings: diagnostics.length - errors, diagnostics };
}

export function formatPolicyChecks(result: ReturnType<typeof policyChecks>): string {
  const title = 'Policy validation · ' + (result.valid ? 'valid' : 'invalid');
  const lines = result.diagnostics.map(item => {
    const scope = [item.hierarchyScope && hierarchyLabels[item.hierarchyScope], item.vendor, item.site, item.role, item.group, item.dimension && consistencyLabels[item.dimension]].filter(Boolean).join(' / ');
    return [item.severity.toUpperCase() + ' [' + item.code + ']', scope, item.message].filter(Boolean).join(' · ');
  });
  return [title + ' · Errors ' + result.errors + ' · Warnings ' + result.warnings, ...lines].join('\n');
}

export function directoryConsistencyPolicy(
  consistency: ConsistencyReport,
  policy: PolicyDocument,
  root: string,
  discoveryErrors: readonly { path: string }[],
  inventory?: ScannedInventory,
) {
  const excluded = [
    ...consistency.excluded,
    ...(inventory?.coverage.unexpected ?? []).map(({ path }) => ({
      deviceId: path, reason: 'capture is not listed in the inventory',
    })),
    ...discoveryErrors.map(({ path }) => ({
      deviceId: relative(root, path).split(sep).join('/') || '.',
      reason: 'capture discovery failed',
    })),
  ];
  const covered = { ...consistency, excluded };
  return {
    result: policy.version === 1 ? evaluateConsistencyPolicy(covered, policy) : evaluatePeerPolicy(covered, policy),
    validation: policyChecks(policy, covered),
  };
}

/** The external inventory may supply IDs and freshness for the same hierarchy members. */
export function assertHierarchyInventory(policy: PolicyDocument | undefined, inventory: readonly InventoryDevice[]): void {
  if (policy?.version !== 3) return;
  const members = new Map(policy.members.map(member => [member.path, member]));
  if (inventory.length !== members.size || inventory.some(({ path, site, role }) => {
    const member = members.get(path);
    return !member || (site !== undefined && site !== member.site) || (role !== undefined && role !== member.role);
  })) {
    throw new InventoryError('--inventory must match version 3 policy member paths and any supplied site and role');
  }
}

function hierarchyChecks(policy: Extract<PeerPolicy, { version: 3 }>) {
  const resolveLayers = hierarchyLayerResolver(policy);
  const explain = hasHierarchyControls(policy);
  return policy.members.flatMap(member => {
    const layers = resolveLayers(member);
    return Object.entries(resolveHierarchySettings(layers)).map(([key, { scope, values, enforced }]) => {
      const dimension = key as ConsistencyDimension;
      return {
        vendor: member.vendor, path: member.path, dimension, expected: values, hierarchyScope: scope,
        ...(explain && {
          enforced,
          overriddenScopes: layers.filter(layer => layer.scope !== scope && layer.expected[dimension] !== undefined)
            .map(layer => layer.scope),
          blockedScopes: layers.filter(layer => layer.blocked?.[dimension] !== undefined).map(layer => layer.scope),
        }),
      };
    });
  });
}

export function serializePolicyResult(result: PolicyResult) {
  if (result.version !== 3) return result;
  const { version, members, rules, status, mismatches, unassessed } = result;
  return {
    version, members, rules, status, mismatches, unassessed, checks: hierarchyChecks(result),
    ...(hasHierarchyControls(result) && { precedence: result.precedence ?? 'role-wins', hierarchyOrder: hierarchyOrder(result) }),
  };
}

export function formatDirectoryPeerPolicy(result: PeerPolicyResult): string {
  const title = result.version === 3 ? hierarchyOrderLabel(result)
    : result.status + ' · grouping by ' + result.grouping.by;
  const lines = [`Configuration consistency policy · ${title}`];
  const label = (value: string) => value.replace(/[\p{Cc}\u2028-\u202e\u2066-\u2069]/gu, ' ');
  const setting = (dimension: ConsistencyDimension, values: string[]) =>
    values.length ? values.map(value => displayConsistencyValue(dimension, value)).join(', ') : 'No explicit setting';
  if (result.version === 3) {
    const members = new Map(result.members.map(member => [member.path, member]));
    for (const check of hierarchyChecks(result)) {
      const { vendor, path, dimension, expected, hierarchyScope, enforced, overriddenScopes, blockedScopes } = check;
      const member = members.get(path)!;
      const origin = hierarchyScope === 'site' ? ` (${label(member.site)})`
        : hierarchyScope === 'role' ? ` (${label(member.site)} / ${label(member.role)})` : '';
      const expectation = `${consistencyLabels[dimension]} — ${setting(dimension, expected)}`;
      lines.push([
        `  ${vendor} · ${label(path)} · ${expectation} · ${hierarchyLabels[hierarchyScope]} expectation${origin}`,
        ...(enforced ? ['Enforced'] : []),
        ...(overriddenScopes?.length ? ['Overrides ' + overriddenScopes.map(scope => hierarchyLabels[scope]).join(', ')] : []),
        ...(blockedScopes?.length ? ['Blocks ' + blockedScopes.map(scope => hierarchyLabels[scope]).join(', ')] : []),
      ].join(' · '));
    }
  } else {
    for (const [vendor, platform] of Object.entries(result.platforms)) {
      lines.push(`  ${vendor}`);
      for (const [dimension, values] of Object.entries(platform.expected)) {
        const id = dimension as ConsistencyDimension;
        lines.push(`    Platform default · ${consistencyLabels[id]} — ${setting(id, values)}`);
      }
      for (const [group, expected] of Object.entries(platform.groups)) {
        for (const [dimension, values] of Object.entries(expected)) {
          const id = dimension as ConsistencyDimension;
          lines.push(`    ${label(group)} override · ${consistencyLabels[id]} — ${setting(id, values)}`);
        }
      }
    }
  }
  for (const { vendor, group, deviceId, dimension, expected, actual, hierarchyScope, enforced, lines: source } of result.mismatches) {
    const origin = hierarchyScope ? ` (${hierarchyLabels[hierarchyScope]}${enforced ? ' · Enforced' : ''})` : '';
    const observation = `expected ${setting(dimension, expected)}${origin}, observed ${setting(dimension, actual)}`;
    lines.push(`  Mismatch · ${vendor} · ${label(group)} · ${label(deviceId)}${source.length ? ' (lines ' + source.join(', ') + ')' : ''} · ${consistencyLabels[dimension]} — ${observation}`);
  }
  for (const { vendor, group, deviceId, dimension, reason, hierarchyScope, enforced, lines: source } of result.unassessed) {
    const detail = [vendor, group, deviceId, dimension && consistencyLabels[dimension]]
      .filter((value): value is string => value !== undefined)
      .map(label);
    if (hierarchyScope) detail.push(hierarchyLabels[hierarchyScope] + ' expectation');
    if (enforced) detail.push('Enforced');
    if (source.length) detail.push('lines ' + source.join(', '));
    lines.push(`  Unassessed${detail.length ? ' · ' + detail.join(' · ') : ''} — ${label(reason)}`);
  }
  return lines.join('\n');
}

export function formatDirectoryPolicyImpact(impact: PolicyImpact, memberCount?: number): string {
  const { status, exitCode, devices, matched, mismatched, unassessed, untargeted, gaps } = impact;
  const coverage = memberCount === undefined ? undefined : hierarchyCoverage(memberCount, impact);
  const outcome = coverage && status === 'pass' ? hierarchyPassLabel(coverage) : status;
  return [
    `Policy impact · ${outcome} · policy exit code ${exitCode}`,
    `  Targeted devices · ${devices} total · ${matched} matched · ${mismatched} mismatched · ${unassessed} unassessed`,
    coverage ? '  ' + hierarchyCoverageText(coverage) : `  Untargeted devices · ${untargeted}`,
    ...(coverage?.targeted === 0 ? ['  Warning · No eligible device has a setting requirement. Membership is still checked.'] : []),
    ...(gaps.length ? [`  Coverage gaps · ${gaps.length}`] : []),
  ].join('\n');
}
