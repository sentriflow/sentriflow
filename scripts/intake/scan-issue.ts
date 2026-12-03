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
//   bun scripts/intake/scan-issue.ts extract   writes the pasted config to $RUNNER_TEMP/config.txt
//                                              (nothing when the form cannot be read)
//   bun scripts/intake/scan-issue.ts scan      reads $RUNNER_TEMP/gitleaks.json when there is a config
//                                              and writes $RUNNER_TEMP/result.json

import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import type { SanitizeCategory } from '@sentriflow/core';
import { RULE_ID } from './comment';
import { extractSubmission } from './extract';
import type { Extracted } from './extract';

/** Lines are 1-based within the pasted config. */
export interface ScanResult {
  status: 'clean' | 'needs-sanitising' | 'manual';
  reason?: Extract<Extracted, { ok: false }>['reason'];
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

/** The vendor id for the form's platform name (ruling A18); "Other or not sure", or a name the form does not offer, detects it. */
export function vendorIdFor(platform: string): string {
  return loadVendorIds().get(platform.trim()) ?? 'auto';
}

/** RuleID and StartLine of each finding, distinct and sorted; every other field (Match, Secret, Line, File) is dropped. */
function readGitleaksReport(report: unknown): ScanResult['gitleaks'] {
  if (!Array.isArray(report)) throw new GitleaksReportError('the report is not a list');
  const seen = new Set<string>();
  const findings: ScanResult['gitleaks'] = [];
  for (const finding of report as unknown[]) {
    if (typeof finding !== 'object' || finding === null) throw new GitleaksReportError('a finding is not an object');
    const { RuleID: rule, StartLine: line } = finding as { RuleID?: unknown; StartLine?: unknown };
    if (typeof rule !== 'string' || !RULE_ID.test(rule)) throw new GitleaksReportError('a finding has no valid RuleID');
    if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) throw new GitleaksReportError('a finding has no valid StartLine');
    const key = `${rule}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({ rule, line });
  }
  return findings.sort((a, b) => (a.rule === b.rule ? a.line - b.line : a.rule < b.rule ? -1 : 1));
}

/** Scans an issue-form body: what the sanitiser would still replace, and the gitleaks findings. Validates the report shape; takes RuleID and StartLine only. */
export function scanSubmission(body: string, gitleaksReport: unknown): ScanResult {
  const extracted = extractSubmission(body);
  if (!extracted.ok) return { status: 'manual', reason: extracted.reason, residual: {}, gitleaks: [] };

  const gitleaks = readGitleaksReport(gitleaksReport);
  const { spans } = sanitizeConfig(extracted.config, { vendorId: vendorIdFor(extracted.platform) });

  const residual: ScanResult['residual'] = {};
  const lines = new Map<SanitizeCategory, Set<number>>();
  for (const span of spans) {
    const entry = residual[span.category] ?? { count: 0, lines: [] };
    entry.count++;
    residual[span.category] = entry;
    const set = lines.get(span.category) ?? new Set<number>();
    set.add(span.line + 1);
    lines.set(span.category, set);
  }
  for (const [category, set] of lines) {
    const entry = residual[category];
    if (entry) entry.lines = [...set].sort((a, b) => a - b);
  }

  const clean = spans.length === 0 && gitleaks.length === 0;
  return { status: clean ? 'clean' : 'needs-sanitising', residual, gitleaks };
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
  const configFile = join(temp, 'config.txt');

  if (mode === 'extract') {
    rmSync(configFile, { force: true });
    const extracted = extractSubmission(body);
    if (!extracted.ok) {
      process.stdout.write(`No config to scan (${extracted.reason}).\n`);
      return;
    }
    writeFileSync(configFile, `${extracted.config}\n`, { mode: 0o600 });
    process.stdout.write('Extracted the config for the scan.\n');
    return;
  }

  const report = extractSubmission(body).ok ? readGitleaksFile(join(temp, 'gitleaks.json')) : undefined;
  const result = scanSubmission(body, report);
  writeFileSync(join(temp, 'result.json'), `${JSON.stringify(result)}\n`);
  rmSync(configFile, { force: true });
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
