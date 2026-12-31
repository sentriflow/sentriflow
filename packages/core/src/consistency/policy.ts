import {
  consistencyLabels, consistencyDimensions, consistencyVendors, isConsistencyVendor, isEndpointDimension, isNoticeDimension,
  type ConsistencyVendor, type ConsistencyCheck, type ConsistencyDimension, type ConsistencyReport, type EndpointDimension,
} from './types';
import { normaliseNotice, noticeKeyFor, noticeModeFor, validNoticeHostname, type NoticeTemplate } from './notices';
import type { HierarchyPolicy } from './hierarchy';
import type { PeerPolicy } from './peer-policy';
import { validAccessValue } from './access-policy';
import { switchAaaScope } from './switch-access';
import { lastSupportedVty } from './vty-issues';
import { canonicalAaa, canonicalEndpoint, identifier, ipAddress, junosInternalSyslog, numberIn, unspecifiedAddress } from './endpoints';
import { compactVtyBindings } from './extract';

export interface ConsistencyPolicy {
  version: 1;
  noticeTemplates?: NoticeTemplate[];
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
  noticeTemplates?: never;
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

// Scope names, VRFs and ACL identifiers are case-sensitive. Normalize only known keywords.
function normalizeKeywords(dimension: ConsistencyDimension, value: string): string {
  switch (dimension) {
    case 'sshVersion': case 'sshCiphers': case 'sshMacs': case 'sshCrypto': case 'bannerDisplay':
      return value.toLowerCase();
    case 'aaa':
      return value.replace(/^\S+/, protocol => protocol.toLowerCase())
        .replace(/ vrf (?=\S+$)/i, ' vrf ');
    case 'managementAcl':
      return value.split(' ').map((word, i) => i === 0 || i === 2 || i === 4 ? word.toLowerCase() : word).join(' ');
    default: return value;
  }
}

export class PolicyScopeConflict extends ConsistencyPolicyError {}

/** Check constraints of the destination reader and return its unique key when it merges declarations. */
function endpointScope(
  vendor: ConsistencyVendor, dimension: EndpointDimension, value: string, row: number,
): string | undefined {
  const words = value.split(' ');
  const aaa = dimension === 'aaa';
  const address = words[aaa ? 1 : 0]!;
  const vrf = words.length >= (aaa ? 4 : 3) && words.at(-2) === 'vrf' ? words.at(-1) : undefined;
  if ((vendor === 'fortinet-fortigate' || vendor === 'juniper-junos') && unspecifiedAddress(address)) {
    throw new ConsistencyPolicyError(`Row ${row} must specify a usable server address for this platform.`);
  }
  if (vendor === 'fortinet-fortigate' && (vrf || (aaa && words.includes('acct-port', 2)))) {
    throw new ConsistencyPolicyError(`Row ${row} uses a VRF or accounting port unavailable in FortiOS comparisons.`);
  }
  if (vendor === 'mikrotik-routeros' && aaa && (words[0] !== 'radius' || !ipAddress(address))) {
    throw new ConsistencyPolicyError(`Row ${row} must specify a RADIUS server by IP address for RouterOS.`);
  }
  if (vendor === 'juniper-junos') {
    if (dimension === 'syslog' && junosInternalSyslog.test(address)) {
      throw new ConsistencyPolicyError(`Row ${row} must specify a remote syslog destination for Junos.`);
    }
    return aaa ? `${words[0]} ${address}` : address;
  }
  if (vendor === 'cisco-nxos' && dimension === 'syslog' &&
      (words[1] === 'tcp' || words[1] === 'udp')) {
    throw new ConsistencyPolicyError(`Row ${row} must specify a syslog server without a transport or port for NX-OS.`);
  }
  if (aaa && (vendor === 'cisco-nxos' || vendor === 'arista-eos')) return `${words[0]} ${address} ${vrf ?? ''}`;
  return undefined;
}

/** Distinct authored values must not give the same control two different requirements. */
export function checkPolicyRow(
  vendor: ConsistencyVendor, dimension: ConsistencyDimension, value: string, entries: Map<string, string>, row: number,
): void {
  const claim = (scope: string, requirement = value) => {
    if (entries.has(scope) && entries.get(scope) !== requirement) {
      throw new PolicyScopeConflict(`Row ${row} conflicts with another requirement for this scope.`);
    }
    entries.set(scope, requirement);
  };
  if (isEndpointDimension(dimension)) {
    const scope = endpointScope(vendor, dimension, value, row);
    if (scope) claim(scope);
    return;
  }
  const [control, option] = value.split(' ');
  switch (dimension) {
    case 'aaaAuthentication': case 'aaaAuthorization':
      if (vendor === 'cisco-ios' || vendor === 'cisco-nxos' || vendor === 'arista-eos') {
        claim(switchAaaScope(vendor, dimension, value)!);
      } else if (vendor === 'juniper-junos') {
        claim(control === 'login-class' ? `login-class ${option}` : control!);
      } else if (vendor === 'mikrotik-routeros') {
        if (dimension === 'aaaAuthentication') claim('login');
        else if (value.startsWith('radius default group ')) claim('radius default group');
      }
      // FortiOS can have local and remote administrators in the same capture.
      break;
    case 'snmpSecurity':
      // Other values summarize potentially many users, groups or destinations.
      if (control === 'agent' || control === 'traps') claim(control);
      break;
    case 'sshVersion': case 'sshCrypto': case 'bannerDisplay':
      claim(control!);
      break;
    case 'sshCiphers': case 'sshMacs':
      // Separate switches, e.g. FortiOS can declare both a list and a CBC toggle.
      claim(/^server (?:mode|cbc|hmac-md5) (?:weak|strong|enabled|disabled)$/.test(value) ? option! : control!);
      break;
    case 'sessionTimeout': {
      const range = /^vty (\d{1,2})(?:-(\d{1,2}))? (\S+) (.+)$/.exec(value);
      if (range) {
        const [, first, last = first, command, duration] = range;
        for (let line = Number(first); line <= Number(last); line++) claim(`vty ${line} ${command}`, duration);
      } else claim(value.replace(/ \d+s(?: output)?$/, ''));
      break;
    }
  }
}

/** Normalize authored rows with the same validators as JSON import. Never echo rejected content. */
export function normalizePolicyRows(vendor: ConsistencyVendor, dimension: ConsistencyDimension, rows: string[]): string[] {
  if (!isConsistencyVendor(vendor) || !consistencyDimensions(vendor).includes(dimension)) {
    throw new ConsistencyPolicyError('Choose a setting supported by this platform.');
  }
  const values: string[] = [];
  const scopes = new Map<string, string>();
  for (const [index, line] of rows.entries()) {
    if (line.length > 512 || !/^[\t -~]*$/.test(line)) {
      throw new ConsistencyPolicyError(`Row ${index + 1} must contain plain text of at most 512 characters.`);
    }
    const text = line.trim().replace(/[\t ]+/g, ' ');
    if (!text) continue;
    if (values.length >= 256) throw new ConsistencyPolicyError('Enter at most 256 values.');
    const normalized = normalizeKeywords(dimension, text);
    const value = canonicalConsistencyValues(vendor, dimension, [normalized])?.[0];
    if (value === undefined || value.length > 512) {
      if (isEndpointDimension(dimension)) {
        throw new ConsistencyPolicyError(`Line ${index + 1} is not a valid ${dimension.toUpperCase()} endpoint.`);
      }
      throw new ConsistencyPolicyError(`Check row ${index + 1} for invalid or incomplete settings.`);
    }
    checkPolicyRow(vendor, dimension, value, scopes, index + 1);
    values.push(value);
  }
  if (dimension === 'managementAcl') {
    const merged = canonicalVty(values);
    if (!merged) throw new ConsistencyPolicyError('VTY ranges must not overlap for the same address family.');
    return merged;
  }
  if (isNoticeDimension(dimension) && values.length > 1) throw new ConsistencyPolicyError('Choose a single banner.');
  return [...new Set(values)].sort();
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
  if (Object.keys(policy).some((key) => !['version', 'vendor', 'expected', 'noticeTemplates'].includes(key))) {
    throw new ConsistencyPolicyError('Policy supports only version, vendor, expected and noticeTemplates keys');
  }
  if (policy.version !== 1) throw new ConsistencyPolicyError('Policy version must be 1');
  if (typeof policy.vendor !== 'string' || !isConsistencyVendor(policy.vendor)) {
    throw new ConsistencyPolicyError('Policy vendor must be a supported consistency platform');
  }
  const vendor = policy.vendor;
  const expected = parseExpected(vendor, policy.expected);
  rejectDuplicateKeys(source);
  return withNoticeTemplates({ version: 1, vendor, expected }, policy.noticeTemplates);
}

type NoticePolicy = ConsistencyPolicy | PeerPolicy | HierarchyPolicy;

/** Validate a private template without exposing its name, wording or sample hostname in errors. */
export function parseNoticeTemplate(input: unknown): NoticeTemplate {
  if (!isRecord(input) || Object.keys(input).some(key => !['fingerprint', 'name', 'text', 'hostname'].includes(key))) {
    throw new ConsistencyPolicyError('A notice template supports only fingerprint, name, text and hostname.');
  }
  const { fingerprint, name, text, hostname } = input;
  const mode = typeof fingerprint === 'string' && noticeModeFor(fingerprint);
  if (!mode) throw new ConsistencyPolicyError('Use a full notice fingerprint with a supported comparison mode.');
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 80 || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(name)) {
    throw new ConsistencyPolicyError('Enter a notice name of 1 to 80 plain text characters.');
  }
  const entry: NoticeTemplate = { fingerprint, name: name.trim() };
  if (!Object.hasOwn(input, 'text')) {
    if (Object.hasOwn(input, 'hostname')) throw new ConsistencyPolicyError('A fingerprint-only notice cannot include a hostname.');
    return entry;
  }
  const normalized = typeof text === 'string' && normaliseNotice(text);
  if (!normalized) throw new ConsistencyPolicyError('Notice text is blank, exceeds 65,536 characters or contains unsupported characters.');
  // With no reliable hostname, extraction keeps literal tokens in hostname modes.
  if (Object.hasOwn(input, 'hostname')) {
    if (!mode.includes('hostname')) throw new ConsistencyPolicyError('Only hostname comparisons accept a sample hostname.');
    if (typeof hostname !== 'string' || !validNoticeHostname(hostname)) {
      throw new ConsistencyPolicyError('Supply a valid sample hostname to compare this notice.');
    }
    entry.hostname = hostname;
  }
  if (noticeKeyFor(normalized, mode, entry.hostname) !== fingerprint) {
    throw new ConsistencyPolicyError('Notice text does not match its fingerprint. Review the wording and comparison mode.');
  }
  entry.text = normalized;
  return entry;
}

/** Resolve authored expectations, including rules currently blocked by enforcement or overrides. */
export function referencedNoticeTemplates(
  document: NoticePolicy, templates: readonly NoticeTemplate[] = document.noticeTemplates ?? [],
): NoticeTemplate[] {
  if (!templates.length) return [];
  const references = new Set<string>();
  function collect(expected: ConsistencyPolicy['expected']): void {
    for (const [key, values] of Object.entries(expected)) {
      if (isNoticeDimension(key) && values?.length) references.add(values[0]!);
    }
  }
  if (document.version === 1) collect(document.expected);
  else if (document.version === 3) {
    for (const rule of document.rules) collect(rule.expected);
  } else {
    for (const platform of Object.values(document.platforms)) {
      collect(platform.expected);
      for (const group of Object.values(platform.groups)) collect(group);
    }
  }
  return templates.filter(entry => references.has(entry.fingerprint));
}

/** Parsers reject orphaned entries. Only an explicit edit should drop approved wording. */
export function withNoticeTemplates<T extends NoticePolicy>(document: T, input: unknown): T {
  if (input === undefined) return document;
  if (!Array.isArray(input) || input.length > 1_024) {
    throw new ConsistencyPolicyError('noticeTemplates must be an array of at most 1,024 templates.');
  }
  let total = 0;
  const seen = new Set<string>();
  const noticeTemplates = Array.from(input, (value: unknown) => {
    if (isRecord(value) && typeof value.text === 'string') total += value.text.length;
    if (total > 1_048_576) throw new ConsistencyPolicyError('Combined notice text exceeds 1,048,576 characters.');
    const entry = parseNoticeTemplate(value);
    if (seen.has(entry.fingerprint)) throw new ConsistencyPolicyError('Each notice fingerprint may have only one template.');
    seen.add(entry.fingerprint);
    return entry;
  });
  if (referencedNoticeTemplates(document, noticeTemplates).length !== noticeTemplates.length) {
    throw new ConsistencyPolicyError('Each notice template must match a declared banner or message expectation.');
  }
  return { ...document, noticeTemplates };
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
  const { version, vendor, expected } = policy;
  return { version, vendor, expected, status, mismatches, unassessed };
}
