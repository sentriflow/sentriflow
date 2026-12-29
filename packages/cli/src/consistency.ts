import { readFile } from 'node:fs/promises';
import { relative, sep } from 'node:path';
import {
  analyzeConsistency,
  ConsistencyPolicyError,
  evaluateConsistencyPolicy,
  MAX_CONFIG_SIZE,
  parseConsistencyPolicy,
  type ConsistencyDevice,
  type ConsistencyPolicy,
  type ConsistencyPolicyResult,
  type ConsistencyReport,
} from '@sentriflow/core';
import { redactPaths } from './errorText';
import { validateInputFilePath } from './security/pathValidator';
import { worstOutcomes, type ScannedInventory } from './scanInventory';
import type { FileResults } from './sarif';

function peer(deviceId: string, file: FileResults | undefined, excluded?: string, group?: string): ConsistencyDevice {
  return {
    deviceId,
    group,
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
): ConsistencyReport {
  if (!inventory) {
    return analyzeConsistency([...worstOutcomes(files).values()].map(({ file, state }) =>
      peer(directoryCaptureId(root, file.filePath), file, state === 'scanned' ? undefined : state)));
  }
  const { coverage: { devices }, filesByPath } = inventory;
  const grouped = devices.some(({ peerGroup }) => peerGroup !== undefined);
  // Unexpected paths are already listed in inventory coverage. Never give them a vote.
  return analyzeConsistency(devices.map(({ deviceId, path, state, freshness, peerGroup }) => {
    const reason = state !== 'scanned' ? state
      : freshness && freshness !== 'fresh' ? `capture time ${freshness}`
      : grouped && !peerGroup ? 'no peer group assigned'
      : undefined;
    return peer(deviceId, filesByPath.get(path), reason, peerGroup);
  }));
}

/** Read the gate before Commander can consume it as another option's value. */
export function readConsistencyPolicyArgument(args: readonly string[]): string | undefined {
  const flag = '--consistency-policy';
  let path: string | undefined;
  for (const [index, arg] of args.entries()) {
    if (arg === '--') break;
    const equals = arg.startsWith(flag + '=');
    if (arg !== flag && !equals) continue;
    if (path !== undefined) throw new ConsistencyPolicyError('Provide the policy file only once');
    const value = equals ? arg.slice(flag.length + 1) : args[index + 1];
    if (!value?.trim() || (!equals && value.startsWith('-'))) {
      throw new ConsistencyPolicyError('Provide a policy file path');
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
): Promise<ConsistencyPolicy> {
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
  return parseConsistencyPolicy(json);
}

export function directoryConsistencyPolicy(
  consistency: ConsistencyReport,
  policy: ConsistencyPolicy,
  root: string,
  discoveryErrors: readonly { path: string }[],
  inventory?: ScannedInventory,
): ConsistencyPolicyResult {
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
  return evaluateConsistencyPolicy({ ...consistency, excluded }, policy);
}
