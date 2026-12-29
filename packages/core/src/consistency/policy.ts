import { consistencyLabels, consistencyDimensions, consistencyVendors, isConsistencyVendor, isEndpointDimension, isNoticeDimension, type ConsistencyVendor, type ConsistencyCheck, type ConsistencyDimension, type ConsistencyReport } from './types';
import { noticeModeFor } from './notices';
import { validAccessValue } from './access-policy';
import { lastSupportedVty } from './vty-issues';
import { canonicalAaa, canonicalEndpoint, identifier, numberIn } from './endpoints';
import { compactVtyBindings } from './extract';

export interface ConsistencyPolicy {
  version: 1;
  vendor: ConsistencyVendor;
  /** Each array is an exact set. An empty array expects no explicit setting. */
  expected: Partial<Record<ConsistencyDimension, string[]>>;
}

export class ConsistencyPolicyError extends Error {
  override name = 'ConsistencyPolicyError';
}

export interface ConsistencyPolicyMismatch {
  group: string;
  deviceId: string;
  dimension: ConsistencyDimension;
  expected: string[];
  actual: string[];
  lines: number[];
}

export interface ConsistencyPolicyUnassessed {
  group?: string;
  deviceId?: string;
  dimension?: ConsistencyDimension;
  reason: string;
  lines: number[];
}

export interface ConsistencyPolicyResult extends ConsistencyPolicy {
  status: 'pass' | 'mismatch' | 'incomplete';
  mismatches: ConsistencyPolicyMismatch[];
  unassessed: ConsistencyPolicyUnassessed[];
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function dimensionsOf(expected: Record<string, unknown>): ConsistencyDimension[] {
  return (Object.keys(consistencyLabels) as ConsistencyDimension[]).filter((key) => Object.hasOwn(expected, key));
}

/** Check object keys after JSON syntax validation, because JSON.parse discards duplicate keys. */
export function rejectDuplicateKeys(json: string): void {
  const keys: Set<string>[] = [];
  for (const [token, name] of json.matchAll(/("(?:\\[\s\S]|[^"\\])*")\s*:|"(?:\\[\s\S]|[^"\\])*"|[{}]/g)) {
    if (token === '{') keys.push(new Set());
    else if (token === '}') keys.pop();
    else if (name !== undefined) {
      const key: string = JSON.parse(name);
      const object = keys.at(-1);
      if (object?.has(key)) throw new ConsistencyPolicyError('Policy object keys must be unique');
      object?.add(key);
    }
  }
}

function canonicalVty(values: string[]): string[] | undefined {
  const bindings = new Map<string, string>();
  for (const value of values) {
    const match = /^vty (\d{1,2})(?:-(\d{1,2}))? (ipv[46]) ([^ ]+)(?: (vrf-also|vrfname [^ ]+))?$/.exec(value);
    if (!match) return undefined;
    const [, first, last = first, family, acl, option] = match;
    if (!numberIn(last, Number(first), lastSupportedVty) || !identifier.test(acl!) ||
        (option?.startsWith('vrfname ') && !identifier.test(option.slice(8)))) return undefined;
    for (let line = Number(first); line <= Number(last); line++) {
      const key = `vty ${line} ${family}`;
      if (bindings.has(key)) return undefined;
      bindings.set(key, option ? `${acl} ${option}` : acl!);
    }
  }
  return compactVtyBindings(bindings).sort();
}

function canonicalConsistencyValues(vendor: ConsistencyVendor, dimension: ConsistencyDimension, values: string[]): string[] | undefined {
  if (dimension === 'managementAcl') return canonicalVty(values);
  if (isNoticeDimension(dimension)) {
    return values.length <= 1 && values.every(value => noticeModeFor(value)) ? values : undefined;
  }
  if (!isEndpointDimension(dimension)) return values.every(value => validAccessValue(vendor, dimension, value)) ? values : undefined;
  const canonical = values.map((value) => dimension === 'aaa' ? canonicalAaa(value, vendor !== 'cisco-ios') : canonicalEndpoint(dimension, value));
  return canonical.every((value): value is string => value !== undefined) ? canonical.sort() : undefined;
}

export function readPolicyJson(json: string): { source: string; document: unknown } {
  const source = json.replace(/^\uFEFF/, '');
  try {
    return { source, document: JSON.parse(source) };
  } catch {
    throw new ConsistencyPolicyError('Policy must be valid JSON');
  }
}

/** Parse the declarative platform policy format. Error messages never contain policy values. */
export function parseConsistencyPolicy(json: string): ConsistencyPolicy {
  const { source, document } = readPolicyJson(json);
  return parsePlatformDocument(source, document);
}

export function parsePlatformDocument(source: string, policy: unknown): ConsistencyPolicy {
  if (!isRecord(policy)) throw new ConsistencyPolicyError('Policy must be an object');
  if (Object.keys(policy).some((key) => !['version', 'vendor', 'expected'].includes(key))) {
    throw new ConsistencyPolicyError('Policy supports only version, vendor and expected keys');
  }
  if (policy.version !== 1) throw new ConsistencyPolicyError('Policy version must be 1');
  if (typeof policy.vendor !== 'string' || !isConsistencyVendor(policy.vendor)) {
    throw new ConsistencyPolicyError('Policy vendor must be a supported consistency platform');
  }
  const vendor = policy.vendor;
  const expected = parseExpected(vendor, policy.expected);
  rejectDuplicateKeys(source);
  return { version: 1, vendor, expected };
}

export function parseExpected(vendor: ConsistencyVendor, input: unknown): ConsistencyPolicy['expected'] {
  if (!isRecord(input)) throw new ConsistencyPolicyError('Policy expected must be an object');
  const dimensions = dimensionsOf(input);
  const supported = consistencyDimensions(vendor);
  if (!dimensions.length || dimensions.length !== Object.keys(input).length ||
      dimensions.some(key => !supported.includes(key))) {
    throw new ConsistencyPolicyError('Policy expected must specify settings supported by this platform: ' + supported.join(', '));
  }
  const expected: ConsistencyPolicy['expected'] = {};
  for (const dimension of dimensions) {
    const values: unknown = input[dimension];
    if (!Array.isArray(values) || !values.every((value): value is string =>
      typeof value === 'string' && value.length > 0 && value.length <= 512 && !/[^\x20-\x7e]/.test(value))) {
      throw new ConsistencyPolicyError(`Policy expected.${dimension} must be an array of normalized setting strings`);
    }
    const sorted = [...new Set(values)].sort();
    if (sorted.length !== values.length) {
      throw new ConsistencyPolicyError(`Policy expected.${dimension} must not contain duplicate values`);
    }
    const canonical = canonicalConsistencyValues(vendor, dimension, sorted);
    if (!canonical || canonical.length !== sorted.length || sorted.some((value, index) => value !== canonical[index])) {
      throw new ConsistencyPolicyError(`Policy expected.${dimension} must use normalized values from the consistency report`);
    }
    expected[dimension] = sorted;
  }
  return expected;
}

export function consistencySetKey(values: readonly string[]): string {
  return JSON.stringify([...new Set(values)].sort());
}

export function sameConsistencyValues(left: readonly string[], right: readonly string[]): boolean {
  return consistencySetKey(left) === consistencySetKey(right);
}

/** Compare exact sets and return the decisions in the check's original variant order. */
export function compareConsistencyCheck(
  check: ConsistencyCheck,
  expected: readonly string[] | undefined,
): { matches: number; mismatches: number; variantMatches: boolean[] } | undefined {
  if (expected === undefined) return undefined;
  const key = consistencySetKey(expected);
  let matches = 0;
  const variantMatches = check.variants.map(({ values, devices }) => {
    const match = consistencySetKey(values) === key;
    if (match) matches += devices.length;
    return match;
  });
  return { matches, mismatches: check.compared - matches, variantMatches };
}

/** Evaluate every requested set independently of advisory peer-majority thresholds. */
export function evaluateConsistencyPolicy(report: ConsistencyReport, policy: ConsistencyPolicy): ConsistencyPolicyResult {
  const mismatches: ConsistencyPolicyMismatch[] = [];
  const unassessed: ConsistencyPolicyUnassessed[] = report.excluded.map((entry) => ({ ...entry, lines: [] }));
  const dimensions = dimensionsOf(policy.expected);
  if (!dimensions.length) throw new ConsistencyPolicyError('Specify at least one expected setting');
  if (!report.groups.some(({ vendor, devices }) => vendor === policy.vendor && devices > 0)) {
    const name = policy.vendor === 'cisco-ios' ? 'Cisco IOS' : consistencyVendors[policy.vendor];
    unassessed.push({ reason: `no eligible ${name} captures`, lines: [] });
  }
  for (const { group, vendor, checks } of report.groups) {
    // Other supported platforms are separate peer groups. Unknown or excluded inputs
    // are still reported above so a missing capture cannot silently pass the gate.
    if (vendor !== policy.vendor) {
      if (!isConsistencyVendor(vendor)) {
        unassessed.push({ group, reason: 'group platform is unsupported', lines: [] });
      }
      continue;
    }
    for (const dimension of dimensions) {
      const expected = [...policy.expected[dimension]!].sort();
      const check = checks.find((entry) => entry.dimension === dimension);
      if (!check) {
        unassessed.push({ group, dimension, reason: 'check unavailable', lines: [] });
        continue;
      }
      if (isNoticeDimension(dimension) && expected.length && noticeModeFor(expected[0]!) !== check.noticeMode) {
        unassessed.push({ group, dimension, reason: 'Run this check using the banner comparison mode in the policy.', lines: [] });
        continue;
      }
      for (const entry of check.unassessed) unassessed.push({ group, dimension, ...entry });
      const comparison = compareConsistencyCheck(check, expected)!;
      for (const [index, { values: actual, devices }] of check.variants.entries()) {
        if (comparison.variantMatches[index]) continue;
        for (const { deviceId, lines } of devices) {
          mismatches.push({ group, deviceId, dimension, expected, actual, lines });
        }
      }
    }
  }
  const status = unassessed.length ? 'incomplete' : mismatches.length ? 'mismatch' : 'pass';
  return { ...policy, status, mismatches, unassessed };
}
