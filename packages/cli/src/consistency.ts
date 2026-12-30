import { readFile } from 'node:fs/promises';
import { relative, sep } from 'node:path';
import {
  analyzeConsistency,
  analyzePeerPolicy,
  comparePeerGroupings,
  consistencyLabels,
  displayConsistencyValue,
  evaluatePeerPolicy,
  groupPeers,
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
  type PeerPolicy,
  type PeerPolicyResult,
  type PolicyImpact,
} from '@sentriflow/core';
import { redactPaths } from './errorText';
import { validateInputFilePath } from './security/pathValidator';
import { InventoryError, worstOutcomes, type ScannedInventory } from './scanInventory';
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
  if (policy?.version !== 2) return explicit;
  if (explicit !== undefined && explicit !== policy.grouping.by) {
    throw new ConsistencyPolicyError('--peer-group-by conflicts with the version 2 policy grouping');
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
): ConsistencyReport {
  const legacyInventoryGrouping = groupBy === undefined && policy?.version !== 2;
  const devices = directoryPeers(files, root, inventory, legacyInventoryGrouping);
  if (policy?.version === 2) return analyzePeerPolicy(devices, policy);
  const preferences: NoticePreferences = policy ? { [policy.vendor]: expectedNoticeModes(policy.expected) } : {};
  return analyzeConsistency(groupBy ? groupPeers(devices, { by: groupBy }) : devices, preferences);
}

export function directoryGroupingAdvice(
  files: readonly FileResults[], root: string, inventory?: ScannedInventory, policy?: PolicyDocument,
): PeerGroupingAdvice {
  const devices = directoryPeers(files, root, inventory, false);
  const grouping = policy?.version === 2 ? policy.grouping : undefined;
  return comparePeerGroupings(devices, grouping?.members, grouping?.patterns);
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
): ConsistencyDevice[] {
  if (!inventory) {
    return [...worstOutcomes(files).values()].map(({ file, state }) => {
      const path = directoryCaptureId(root, file.filePath);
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

export function readPeerGroupArgument(args: readonly string[]): string | undefined {
  return readUniqueOption(args, '--peer-group-by', duplicate => new InventoryError(
    duplicate ? 'Provide --peer-group-by only once' : 'Provide a method for --peer-group-by',
  ));
}

function readUniqueOption(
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
  return parsePolicyDocument(json);
}

export function directoryConsistencyPolicy(
  consistency: ConsistencyReport,
  policy: PolicyDocument,
  root: string,
  discoveryErrors: readonly { path: string }[],
  inventory?: ScannedInventory,
): PolicyResult {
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
  return policy.version === 2 ? evaluatePeerPolicy(covered, policy) : evaluateConsistencyPolicy(covered, policy);
}

export function formatDirectoryPeerPolicy(result: PeerPolicyResult): string {
  const lines = [`Configuration consistency policy · ${result.status} · grouping by ${result.grouping.by}`];
  const label = (value: string) => value.replace(/[\p{Cc}\u2028-\u202e\u2066-\u2069]/gu, ' ');
  const setting = (dimension: ConsistencyDimension, values: string[]) =>
    values.length ? values.map(value => displayConsistencyValue(dimension, value)).join(', ') : 'No explicit setting';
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
  for (const { vendor, group, deviceId, dimension, expected, actual, lines: source } of result.mismatches) {
    lines.push(`  Mismatch · ${vendor} · ${label(group)} · ${label(deviceId)}${source.length ? ' (lines ' + source.join(', ') + ')' : ''} · ${consistencyLabels[dimension]} — expected ${setting(dimension, expected)}, observed ${setting(dimension, actual)}`);
  }
  for (const { vendor, group, deviceId, dimension, reason, lines: source } of result.unassessed) {
    const detail = [vendor, group, deviceId, dimension && consistencyLabels[dimension]]
      .filter((value): value is string => value !== undefined)
      .map(label);
    if (source.length) detail.push('lines ' + source.join(', '));
    lines.push(`  Unassessed${detail.length ? ' · ' + detail.join(' · ') : ''} — ${label(reason)}`);
  }
  return lines.join('\n');
}

export function formatDirectoryPolicyImpact(impact: PolicyImpact): string {
  const { status, exitCode, devices, matched, mismatched, unassessed, untargeted, gaps } = impact;
  return [
    `Policy impact · ${status} · policy exit code ${exitCode}`,
    `  Targeted devices · ${devices} total · ${matched} matched · ${mismatched} mismatched · ${unassessed} unassessed`,
    `  Untargeted devices · ${untargeted}`,
    ...(gaps.length ? [`  Coverage gaps · ${gaps.length}`] : []),
  ].join('\n');
}
