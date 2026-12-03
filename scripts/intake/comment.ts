// The comment and labels of the share-config intake scan (gecko#60 Task 10). The comment is built
// from fixed sentences, category names, field names, gitleaks rule ids that match RULE_ID, and integers: no value
// from the config or from the gitleaks report can reach it. The result is validated again here, so a
// result.json that is missing or not the expected shape reads as `manual` (ruling B14).
//
// The workflow runs this in a step without a token; the next step posts the files with gh:
//   bun scripts/intake/comment.ts   reads $RUNNER_TEMP/result.json and writes comment.md,
//                                   labels-add.txt and labels-remove.txt there
// If this script cannot run, the workflow writes the FAILED_TEXT comment and the manual-scan label
// itself.

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { SANITIZE_CATEGORIES } from '../../packages/core/src/sanitize/types';
import type { SanitizeCategory } from '../../packages/core/src/sanitize/types';
import { RULE_ID } from './rule-id';
import type { ScanField, ScanResult } from './scan-issue';

export const MARKER = '<!-- share-config-intake -->';

/** A result that is not the shape scan-issue.ts writes. */
export class CommentInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CommentInputError';
  }
}

const CLEAN =
  'Automated scan: nothing found. The sanitiser would replace nothing more, and gitleaks reported nothing. A maintainer still reads every submission before accepting it.';
const NEEDS = 'Automated scan: this config does not look fully sanitised.';
const NEEDS_END =
  'If any of these is a real credential, change it on the device now: this issue is public. Then run the config through the sanitiser again and edit the issue. Editing re-runs this scan.';
const MANUAL =
  'Automated scan: the config could not be read from the form. Paste the whole sanitised config into the "Sanitised config" field and leave the other fields as they are: an attached file is not read, and a config longer than GitHub allows in an issue cannot be shared this way yet. Editing the issue re-runs this scan.';
/** After the list, when a field other than the config holds a residual. */
const FIELDS_HINT =
  'The title and the answers are read as config text, so a word after `password`, `key` or `hostname` counts as a value. Reword them without names, addresses or values.';

/** The fields the scan reads besides the config, in the order the comment lists them (scan-issue.ts SCAN_FIELDS), each with its fixed line. */
const FIELD_LINES: ReadonlyArray<readonly [ScanField, string]> = [
  ['title', '- the issue title holds something the sanitiser would replace'],
  ['version', '- the "Software version" answer holds something the sanitiser would replace'],
  ['notes', '- the "Notes" answer holds something the sanitiser would replace'],
];
const FIELDS: ReadonlySet<string> = new Set(FIELD_LINES.map((f) => f[0]));
/** Also the workflow's fallback comment when this script cannot run (asserted by tests/github/intake-workflow.test.ts). */
export const FAILED_TEXT = 'Automated scan: the scan could not finish. A maintainer will scan it by hand.';

/** Core's category names, as the playground's share panel words them. */
const CATEGORY_NAMES: Readonly<Record<SanitizeCategory, string>> = {
  secret: 'secrets',
  'snmp-community': 'SNMP communities',
  account: 'account names',
  ipv4: 'public IPv4 addresses',
  ipv6: 'public IPv6 addresses',
  mac: 'MAC addresses',
  serial: 'serial numbers',
  name: 'host or domain names',
  text: 'descriptions or comments',
  token: 'key-like tokens',
};

const STATUSES: ReadonlySet<string> = new Set(['clean', 'needs-sanitising', 'manual']);
/** The form could not be read: the contributor's side. `scan-incomplete` (gitleaks did not read the file) is ours, as is a missing reason. */
const FORM_REASONS: ReadonlySet<string> = new Set(['no-form', 'no-config', 'not-pasted']);
const REASONS: ReadonlySet<string> = new Set([...FORM_REASONS, 'scan-incomplete']);
const CATEGORIES: ReadonlySet<string> = new Set(SANITIZE_CATEGORIES);
const LABELS = ['scan-clean', 'needs-sanitising', 'manual-scan'] as const;

const MAX_LINES = 10;
const MAX_RULES = 20;
const MAX_LINE_NUMBER = 1_000_000;

const isLineNumber = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= MAX_LINE_NUMBER;

/** Checks every field the comment uses; throws CommentInputError on anything else. */
function validate(value: unknown): ScanResult {
  if (typeof value !== 'object' || value === null) throw new CommentInputError('the result is not an object');
  const { status, reason, residual, gitleaks, fields } = value as Record<string, unknown>;
  if (typeof status !== 'string' || !STATUSES.has(status)) throw new CommentInputError('unknown status');
  if (reason !== undefined && (typeof reason !== 'string' || !REASONS.has(reason) || status !== 'manual')) throw new CommentInputError('unknown reason');
  if (typeof residual !== 'object' || residual === null || Array.isArray(residual)) throw new CommentInputError('residual is not an object');
  if (!Array.isArray(gitleaks)) throw new CommentInputError('gitleaks is not a list');

  const out: ScanResult = { status: status as ScanResult['status'], residual: {}, gitleaks: [] };
  if (reason !== undefined) out.reason = reason as NonNullable<ScanResult['reason']>;
  for (const [category, entry] of Object.entries(residual)) {
    if (!CATEGORIES.has(category)) throw new CommentInputError('unknown category');
    const { count, lines } = (typeof entry === 'object' && entry !== null ? entry : {}) as { count?: unknown; lines?: unknown };
    if (!isLineNumber(count)) throw new CommentInputError('a count is not a positive integer');
    if (!Array.isArray(lines) || lines.length === 0 || !lines.every(isLineNumber)) throw new CommentInputError('a line is not a positive integer');
    out.residual[category as SanitizeCategory] = { count, lines: [...(lines as number[])] };
  }
  for (const finding of gitleaks as unknown[]) {
    const { rule, line } = (typeof finding === 'object' && finding !== null ? finding : {}) as { rule?: unknown; line?: unknown };
    if (typeof rule !== 'string' || !RULE_ID.test(rule)) throw new CommentInputError('a gitleaks rule id is not plain');
    if (!isLineNumber(line)) throw new CommentInputError('a gitleaks line is not a positive integer');
    out.gitleaks.push({ rule, line });
  }

  if (fields !== undefined) {
    // present only with something in it, each name once, and only on a result that found something
    if (!Array.isArray(fields) || fields.length === 0 || status !== 'needs-sanitising') throw new CommentInputError('fields is not a list of field names');
    const names = new Set<string>();
    for (const field of fields as unknown[]) {
      if (typeof field !== 'string' || !FIELDS.has(field) || names.has(field)) throw new CommentInputError('unknown or repeated field');
      names.add(field);
    }
    out.fields = FIELD_LINES.map((f) => f[0]).filter((f) => names.has(f));
  }

  const found = Object.keys(out.residual).length > 0 || out.gitleaks.length > 0 || (out.fields?.length ?? 0) > 0;
  if ((status === 'needs-sanitising') !== found) throw new CommentInputError('the status does not match the findings');
  return out;
}

/** "on line 7", "on lines 2 and 9", "on lines 14, 20 and 33", "on lines 1, …, 10 and 15 other lines". */
function onLines(lines: readonly number[]): string {
  const sorted = [...new Set(lines)].sort((a, b) => a - b);
  if (sorted.length === 1) return `on line ${sorted[0]}`;
  if (sorted.length > MAX_LINES) {
    const shown = sorted.slice(0, MAX_LINES);
    return `on lines ${shown.join(', ')} and ${sorted.length - MAX_LINES} other lines`;
  }
  return `on lines ${sorted.slice(0, -1).join(', ')} and ${sorted[sorted.length - 1]}`;
}

/** The comment for a result that `validate` returned. */
function render(r: ScanResult): string {
  if (r.status === 'clean') return `${MARKER}\n${CLEAN}\n`;
  if (r.status === 'manual') return `${MARKER}\n${r.reason !== undefined && FORM_REASONS.has(r.reason) ? MANUAL : FAILED_TEXT}\n`;

  const items: string[] = [];
  for (const category of SANITIZE_CATEGORIES) {
    const entry = r.residual[category];
    if (entry) items.push(`- ${CATEGORY_NAMES[category]}: ${entry.count}, ${onLines(entry.lines)} of the pasted config`);
  }
  const byRule = new Map<string, number[]>();
  for (const f of r.gitleaks) byRule.set(f.rule, [...(byRule.get(f.rule) ?? []), f.line]);
  const rules = [...byRule.keys()].sort();
  for (const rule of rules.slice(0, MAX_RULES)) {
    const lines = byRule.get(rule) ?? [];
    items.push(`- gitleaks rule \`${rule}\`: ${lines.length}, ${onLines(lines)} of the pasted config`);
  }
  if (rules.length > MAX_RULES) items.push(`- ${rules.length - MAX_RULES} more gitleaks rules`);
  const fields = new Set<string>(r.fields ?? []);
  for (const [field, line] of FIELD_LINES) if (fields.has(field)) items.push(line);
  const hint = fields.size > 0 ? [FIELDS_HINT, ''] : [];
  return [MARKER, NEEDS, '', ...items, '', ...hint, NEEDS_END, ''].join('\n');
}

/** The comment for a scan result. Throws CommentInputError for a result that is not the expected shape. */
export function renderComment(result: ScanResult): string {
  return render(validate(result));
}

/** The label to add for a result, and the other two to remove. */
export function labelsFor(result: ScanResult): { add: string[]; remove: string[] } {
  const add = result.status === 'clean' ? 'scan-clean' : result.status === 'needs-sanitising' ? 'needs-sanitising' : 'manual-scan';
  return { add: [add], remove: LABELS.filter((l) => l !== add) };
}

/** The result in result.json, validated; a missing or invalid file reads as `manual` with no reason (the scan did not finish). */
export function parseResult(text: string | undefined): ScanResult {
  const manual: ScanResult = { status: 'manual', residual: {}, gitleaks: [] };
  if (text === undefined) return manual;
  try {
    return validate(JSON.parse(text));
  } catch {
    return manual;
  }
}

function main(): void {
  const temp = process.env.RUNNER_TEMP;
  if (!temp) throw new CommentInputError('RUNNER_TEMP is not set');
  let text: string | undefined;
  try {
    text = readFileSync(join(temp, 'result.json'), 'utf8');
  } catch {
    text = undefined;
  }
  const result = parseResult(text);
  const labels = labelsFor(result);
  writeFileSync(join(temp, 'comment.md'), render(result));
  writeFileSync(join(temp, 'labels-add.txt'), labels.add.join(','));
  writeFileSync(join(temp, 'labels-remove.txt'), labels.remove.join(','));
  process.stdout.write(`Comment ready: ${result.status}.\n`);
}

if (import.meta.main) {
  try {
    main();
  } catch (error) {
    const name = error instanceof Error && /^[A-Za-z]{1,64}$/.test(error.constructor.name) ? error.constructor.name : 'Error';
    process.stderr.write(`The comment could not be written (${name}).\n`);
    process.exit(1);
  }
}
