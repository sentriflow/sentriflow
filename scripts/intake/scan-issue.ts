// The share-config intake scan (gecko#60 Task 10), run by .github/workflows/share-config-intake.yml
// on an issue event. The first scanner is the engine itself: the pasted config goes through
// `sanitizeConfig`, and whatever it would still replace is reported. gitleaks is the second layer,
// for what the engine does not know (cloud keys, tokens, private keys).
//
// The issue body is untrusted. It is read from the event file at $GITHUB_EVENT_PATH, never from the
// workflow's expressions. The result holds category names, counts, gitleaks rule ids and line
// numbers only, and the script prints fixed sentences only: on any error, one sentence and the
// error's class name.
//
// The scan fails closed. gitleaks reads the scan file, not the bare config: a fixed first line, so
// that gitleaks does not sniff the file as binary from the config's first bytes (it skips such a
// file without a word), then the config, a fixed separator line, then a canary line, a fresh AWS-key-shaped value that the
// default rules flag. A report without the canary means gitleaks did not read the file, and the
// result is `manual` (reason `scan-incomplete`).
//
//   bun scripts/intake/scan-issue.ts extract   writes the scan file to $RUNNER_TEMP/config.txt
//                                              (nothing when the form cannot be read)
//   bun scripts/intake/scan-issue.ts scan      reads $RUNNER_TEMP/gitleaks.json when there is a config
//                                              and writes $RUNNER_TEMP/result.json

import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { detectVendorWithConfidence, sanitizeConfig } from '@sentriflow/core';
import type { SanitizeCategory } from '@sentriflow/core';
import { extractSubmission } from './extract';
import type { ExtractFailure } from './extract';
import { RULE_ID } from './rule-id';

/** Lines are 1-based within the pasted config. */
export interface ScanResult {
  status: 'clean' | 'needs-sanitising' | 'manual';
  /** Why the scan is manual: the form could not be read, or gitleaks did not read the config. Absent when the scan failed. */
  reason?: ExtractFailure | 'scan-incomplete';
  residual: Partial<Record<SanitizeCategory, { count: number; lines: number[] }>>;
  gitleaks: Array<{ rule: string; line: number }>;
}

/** The gitleaks report is missing or not the shape gitleaks writes. */
export class GitleaksReportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GitleaksReportError';
  }
}

/** The event file is missing or does not hold an issue. */
export class IntakeEventError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IntakeEventError';
  }
}

/** The script was run without its mode or its environment. */
export class IntakeUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IntakeUsageError';
  }
}

/** packages/rules-default/content/vendors.yaml is not the list of platforms the form offers. */
export class VendorListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VendorListError';
  }
}

// ---------------------------------------------------------------------------------------------
// The scan file

/** The first line of the scan file: plain text, so gitleaks reads the file as text. */
export const SCAN_FILE_HEADER = '# share-config intake';

/**
 * The line between the config and the canary. It starts with no word character, so a rule that
 * reads a value across a line break (generic-api-key after a dangling `aws_secret=` on the config's
 * last line) cannot take it, or the canary, as a value.
 */
export const SCAN_FILE_SEPARATOR = '# end of submitted config';

/** The gitleaks default rule the canary is shaped for. */
export const CANARY_RULE = 'aws-access-token';

const CANARY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const CANARY_MIN_ENTROPY = 3.5; // the rule asks for 3

const entropy = (s: string): number => {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / s.length) * Math.log2(n / s.length);
  return bits;
};

/** A fresh value in the shape of an AWS access key id ("AKIA" and 16 base-32 letters), random per run: never a real credential. */
export function makeCanary(): string {
  for (;;) {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    let canary = 'AKIA';
    for (const b of bytes) canary += CANARY_ALPHABET[b % CANARY_ALPHABET.length] ?? 'A';
    // the rule's own allowlist skips values that end in EXAMPLE
    if (entropy(canary) >= CANARY_MIN_ENTROPY && !canary.endsWith('EXAMPLE')) return canary;
  }
}

/** The text gitleaks scans: the header line, the pasted config (its line n is line n + 1), the separator line, the canary line. */
export function scanFileText(config: string, canary: string): string {
  return `${SCAN_FILE_HEADER}\n${config}\n${SCAN_FILE_SEPARATOR}\n${canary}\n`;
}

// ---------------------------------------------------------------------------------------------
// Platforms

const VENDORS_YAML = join(import.meta.dir, '..', '..', 'packages', 'rules-default', 'content', 'vendors.yaml');

let vendorIds: ReadonlyMap<string, string> | undefined;

/** The form's platform names (vendors.yaml `name`) by vendor id. */
const loadVendorIds = (): ReadonlyMap<string, string> => {
  if (vendorIds) return vendorIds;
  const list: unknown = Bun.YAML.parse(readFileSync(VENDORS_YAML, 'utf8'));
  if (!Array.isArray(list)) throw new VendorListError('vendors.yaml is not a list');
  const map = new Map<string, string>();
  for (const entry of list as unknown[]) {
    if (typeof entry !== 'object' || entry === null) throw new VendorListError('a vendors.yaml entry is not a mapping');
    const { id, name } = entry as { id?: unknown; name?: unknown };
    if (typeof id !== 'string' || typeof name !== 'string') throw new VendorListError('a vendors.yaml entry has no id or name');
    map.set(name, id);
  }
  vendorIds = map;
  return map;
};

/** The form's platform name for a vendor id; undefined for an id the form does not offer. */
export function platformNameFor(vendorId: string): string | undefined {
  for (const [name, id] of loadVendorIds()) if (id === vendorId) return name;
  return undefined;
}

/** The vendor id for the form's platform name (ruling A18); "Other or not sure", or a name the form does not offer, detects it. */
export function vendorIdFor(platform: string): string {
  return loadVendorIds().get(platform.trim()) ?? 'auto';
}

/**
 * The vendor ids to sanitise with (ruling A18, amended): the named platform, and also the detected
 * one when detection is confident and differs, so a wrong choice on the form cannot hide a
 * statement. "Other or not sure" is detection alone.
 */
function vendorsToScan(config: string, platform: string): string[] {
  const named = vendorIdFor(platform);
  if (named === 'auto') return ['auto'];
  const detected = detectVendorWithConfidence(config);
  return detected.confidence === 'high' && detected.vendor && detected.vendor.id !== named ? [named, detected.vendor.id] : [named];
}

/**
 * What the sanitiser would still replace in a pasted config, by category: under each vendor id to
 * scan with, the larger count of a category and the union of its lines (1-based).
 */
export function sanitiserResidual(config: string, platform: string): ScanResult['residual'] {
  const counts = new Map<SanitizeCategory, number>();
  const lines = new Map<SanitizeCategory, Set<number>>();
  for (const vendorId of vendorsToScan(config, platform)) {
    const run = new Map<SanitizeCategory, number>();
    for (const span of sanitizeConfig(config, { vendorId }).spans) {
      run.set(span.category, (run.get(span.category) ?? 0) + 1);
      const set = lines.get(span.category) ?? new Set<number>();
      set.add(span.line + 1);
      lines.set(span.category, set);
    }
    for (const [category, n] of run) counts.set(category, Math.max(n, counts.get(category) ?? 0));
  }
  const residual: ScanResult['residual'] = {};
  for (const [category, count] of counts) residual[category] = { count, lines: [...(lines.get(category) ?? [])].sort((a, b) => a - b) };
  return residual;
}

// ---------------------------------------------------------------------------------------------
// The scan

/**
 * RuleID and StartLine of each finding, distinct and sorted, moved to lines of the pasted config;
 * every other field (Match, Secret, Line, File) is dropped. `canary` is whether gitleaks reported
 * the canary line, which is how we know it read the file; findings on the header, separator and
 * canary lines are dropped.
 */
export function readGitleaksReport(report: unknown, configLines: number): { findings: ScanResult['gitleaks']; canary: boolean } {
  if (!Array.isArray(report)) throw new GitleaksReportError('the report is not a list');
  const separatorLine = configLines + 2;
  const canaryLine = configLines + 3;
  const seen = new Set<string>();
  const findings: ScanResult['gitleaks'] = [];
  let canary = false;
  for (const finding of report as unknown[]) {
    if (typeof finding !== 'object' || finding === null) throw new GitleaksReportError('a finding is not an object');
    const { RuleID: rule, StartLine: line } = finding as { RuleID?: unknown; StartLine?: unknown };
    if (typeof rule !== 'string' || !RULE_ID.test(rule)) throw new GitleaksReportError('a finding has no valid RuleID');
    if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) throw new GitleaksReportError('a finding has no valid StartLine');
    if (line === canaryLine && rule === CANARY_RULE) canary = true;
    if (line === 1 || line >= separatorLine) continue;
    const key = `${rule}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({ rule, line: line - 1 });
  }
  findings.sort((a, b) => (a.rule === b.rule ? a.line - b.line : a.rule < b.rule ? -1 : 1));
  return { findings, canary };
}

/**
 * Scans an issue-form body: what the sanitiser would still replace, and the gitleaks findings.
 * `gitleaksReport` is gitleaks' JSON report on the scan file (`scanFileText`); its shape is
 * validated and only RuleID and StartLine are taken. A report without the canary gives `manual`.
 */
export function scanSubmission(body: string, gitleaksReport: unknown): ScanResult {
  const extracted = extractSubmission(body);
  if (!extracted.ok) return { status: 'manual', reason: extracted.reason, residual: {}, gitleaks: [] };

  const { findings, canary } = readGitleaksReport(gitleaksReport, extracted.config.split('\n').length);
  if (!canary) return { status: 'manual', reason: 'scan-incomplete', residual: {}, gitleaks: [] };

  const residual = sanitiserResidual(extracted.config, extracted.platform);
  const clean = Object.keys(residual).length === 0 && findings.length === 0;
  return { status: clean ? 'clean' : 'needs-sanitising', residual, gitleaks: findings };
}

// ---------------------------------------------------------------------------------------------
// The command the workflow runs.

/** The issue body from the event file; '' when the issue has no body. */
function readIssueBody(path: string): string {
  let event: unknown;
  try {
    event = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new IntakeEventError('the event file cannot be read');
  }
  const issue = typeof event === 'object' && event !== null ? (event as { issue?: unknown }).issue : undefined;
  if (typeof issue !== 'object' || issue === null) throw new IntakeEventError('the event holds no issue');
  const body = (issue as { body?: unknown }).body;
  if (body === null || body === undefined) return '';
  if (typeof body !== 'string') throw new IntakeEventError('the issue body is not text');
  return body;
}

function readGitleaksFile(path: string): unknown {
  if (!existsSync(path)) throw new GitleaksReportError('there is no report');
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new GitleaksReportError('the report is not JSON');
  }
}

const env = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new IntakeUsageError('an environment variable is not set');
  return value;
};

function main(mode: string | undefined): void {
  if (mode !== 'extract' && mode !== 'scan') throw new IntakeUsageError('the mode is extract or scan');
  const body = readIssueBody(env('GITHUB_EVENT_PATH'));
  const temp = env('RUNNER_TEMP');
  const scanFile = join(temp, 'config.txt');

  if (mode === 'extract') {
    rmSync(scanFile, { force: true });
    const extracted = extractSubmission(body);
    if (!extracted.ok) {
      process.stdout.write(`No config to scan (${extracted.reason}).\n`);
      return;
    }
    writeFileSync(scanFile, scanFileText(extracted.config, makeCanary()), { mode: 0o600 });
    process.stdout.write('Extracted the config for the scan.\n');
    return;
  }

  const report = extractSubmission(body).ok ? readGitleaksFile(join(temp, 'gitleaks.json')) : undefined;
  const result = scanSubmission(body, report);
  writeFileSync(join(temp, 'result.json'), `${JSON.stringify(result)}\n`);
  rmSync(scanFile, { force: true });
  process.stdout.write(`Scan result: ${result.status}.\n`);
}

if (import.meta.main) {
  try {
    main(process.argv[2]);
  } catch (error) {
    const name = error instanceof Error && /^[A-Za-z]{1,64}$/.test(error.constructor.name) ? error.constructor.name : 'Error';
    process.stderr.write(`The scan could not finish (${name}).\n`);
    process.exit(1);
  }
}
