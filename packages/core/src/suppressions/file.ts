// packages/core/src/suppressions/file.ts
//
// `.sentriflow-suppressions.json`: a committed, reviewable list of accepted
// findings shared by the CLI (CI) and the VS Code extension. Pure functions:
// callers read/write the file and pass its text.

import { SentriflowError } from '../errors';
import type {
  LoadedSuppressionFile,
  SuppressionFile,
  SuppressionFileEntry,
} from './types';

/** Default file name (the CLI looks for it in the working directory only). */
export const SUPPRESSION_FILE_NAME = '.sentriflow-suppressions.json';

/** Current schema version of the suppression file. */
export const SUPPRESSION_FILE_VERSION = 1;

/** Raised when a suppression file is not valid JSON or does not match the schema. */
export class SuppressionFileError extends SentriflowError {
  constructor(message: string, problems: string[] = []) {
    super(
      'SUPPRESSION_FILE_ERROR',
      problems.length > 0 ? `${message}:\n  - ${problems.join('\n  - ')}` : message,
      problems.length > 0 ? { problems } : undefined
    );
    this.name = 'SuppressionFileError';
  }
}

const TOP_LEVEL_KEYS = new Set(['$schema', 'version', 'suppressions']);
const ENTRY_KEYS = new Set([
  'ruleId',
  'file',
  'line',
  'match',
  'message',
  'reason',
  'author',
  'created',
  'expires',
]);

const ISO_DATE_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})?)?$/;

/**
 * Parses an ISO date (`YYYY-MM-DD`) or timestamp (`YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH:MM]`)
 * to epoch milliseconds. Calendar values must be real (no 2026-02-30 roll-over).
 * A timestamp without an offset is UTC, so expiry does not depend on the
 * machine's time zone. Returns undefined for anything else.
 */
function parseIsoDate(value: string): number | undefined {
  const m = ISO_DATE_RE.exec(value);
  if (!m) return undefined;
  const [y, mo, d, h = 0, mi = 0, sec = 0] = [m[1], m[2], m[3], m[4], m[5], m[6]].map((v) =>
    v === undefined ? undefined : Number(v)
  );
  if (y === undefined || mo === undefined || d === undefined) return undefined;
  if (h > 23 || mi > 59 || sec > 59) return undefined;
  const day = new Date(Date.UTC(y, mo - 1, d));
  if (day.getUTCFullYear() !== y || day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d) {
    return undefined;
  }
  const ms = m[7] ? Number(`0.${m[7]}`) * 1000 : 0;
  let offsetMinutes = 0;
  const tz = m[8];
  if (tz && tz !== 'Z') {
    const oh = Number(tz.slice(1, 3));
    const om = Number(tz.slice(-2));
    if (oh > 23 || om > 59) return undefined;
    offsetMinutes = (tz.startsWith('-') ? -1 : 1) * (oh * 60 + om);
  }
  return Date.UTC(y, mo - 1, d, h, mi, sec, Math.floor(ms)) - offsetMinutes * 60_000;
}

function isIsoDate(value: string): boolean {
  return parseIsoDate(value) !== undefined;
}

/** Expiry instant: a date-only value stays active until the end of that UTC day. */
function expiryTime(expires: string): number {
  const at = parseIsoDate(expires) ?? Number.NaN;
  return /^\d{4}-\d{2}-\d{2}$/.test(expires) ? at + 86_400_000 - 1 : at;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Whether a suppression reason says something: it holds at least one letter or
 * digit. A reason of punctuation or invisible characters (zero-width space,
 * soft hyphen, word joiner) explains nothing to a reviewer.
 */
export function isUsableReason(reason: string): boolean {
  return /[\p{L}\p{N}]/u.test(reason);
}

function validateEntry(
  raw: unknown,
  index: number,
  problems: string[]
): SuppressionFileEntry | null {
  const at = `suppressions[${index}]`;
  if (!isRecord(raw)) {
    problems.push(`${at} must be an object`);
    return null;
  }
  const before = problems.length;
  for (const key of Object.keys(raw)) {
    if (!ENTRY_KEYS.has(key)) problems.push(`${at}.${key} is not a known property`);
  }
  if (!nonEmptyString(raw.ruleId)) problems.push(`${at}.ruleId must be a non-empty string`);
  if (!nonEmptyString(raw.file)) problems.push(`${at}.file must be a non-empty string`);
  if (!nonEmptyString(raw.reason)) {
    problems.push(`${at}.reason is required and must be a non-empty string`);
  } else if (!isUsableReason(raw.reason)) {
    problems.push(`${at}.reason must contain a letter or digit`);
  }
  if (
    raw.line !== undefined &&
    !(typeof raw.line === 'number' && Number.isInteger(raw.line) && raw.line >= 1)
  ) {
    problems.push(`${at}.line must be a positive integer (1-based)`);
  }
  if (raw.match !== undefined && !nonEmptyString(raw.match)) {
    problems.push(`${at}.match must be a non-empty string`);
  }
  if (raw.message !== undefined && !nonEmptyString(raw.message)) {
    problems.push(`${at}.message must be a non-empty string`);
  }
  if (raw.author !== undefined && typeof raw.author !== 'string') {
    problems.push(`${at}.author must be a string`);
  }
  for (const key of ['created', 'expires'] as const) {
    const v = raw[key];
    if (v !== undefined && !(typeof v === 'string' && isIsoDate(v))) {
      problems.push(
        `${at}.${key} must be a valid ISO date (YYYY-MM-DD) or timestamp (YYYY-MM-DDTHH:MM[:SS][Z|±HH:MM], UTC when no offset)`
      );
    }
  }
  if (problems.length > before) return null;

  const entry: SuppressionFileEntry = {
    ruleId: (raw.ruleId as string).trim(),
    file: (raw.file as string).trim(),
    reason: (raw.reason as string).trim(),
  };
  if (typeof raw.line === 'number') entry.line = raw.line;
  if (typeof raw.match === 'string') entry.match = raw.match;
  if (typeof raw.message === 'string') entry.message = raw.message;
  if (typeof raw.author === 'string') entry.author = raw.author;
  if (typeof raw.created === 'string') entry.created = raw.created;
  if (typeof raw.expires === 'string') entry.expires = raw.expires;
  return entry;
}

function parseAndValidate(jsonText: string): SuppressionFileEntry[] {
  let data: unknown;
  try {
    data = JSON.parse(jsonText);
  } catch (e) {
    throw new SuppressionFileError(
      `Invalid suppression file: ${e instanceof Error ? e.message : String(e)}`
    );
  }
  if (!isRecord(data)) {
    throw new SuppressionFileError('Invalid suppression file: top level must be an object');
  }
  const problems: string[] = [];
  for (const key of Object.keys(data)) {
    if (!TOP_LEVEL_KEYS.has(key)) problems.push(`${key} is not a known property`);
  }
  if (data.version !== SUPPRESSION_FILE_VERSION) {
    problems.push(`version must be ${SUPPRESSION_FILE_VERSION}`);
  }
  if (!Array.isArray(data.suppressions)) {
    problems.push('suppressions must be an array');
  }
  const entries: SuppressionFileEntry[] = [];
  if (Array.isArray(data.suppressions)) {
    data.suppressions.forEach((raw, i) => {
      const entry = validateEntry(raw, i, problems);
      if (entry) entries.push(entry);
    });
  }
  if (problems.length > 0) {
    throw new SuppressionFileError('Invalid suppression file', problems);
  }
  return entries;
}

/**
 * Parses and validates the text of a suppression file.
 *
 * @throws SuppressionFileError on invalid JSON or any schema violation
 *         (e.g. a missing or empty `reason`), listing every problem found.
 * @returns Active entries; entries past their `expires` date are returned
 *          separately in `expired` with a warning each.
 */
export function loadSuppressionFile(
  jsonText: string,
  options: { now?: Date } = {}
): LoadedSuppressionFile {
  const all = parseAndValidate(jsonText);
  const now = (options.now ?? new Date()).getTime();
  const entries: SuppressionFileEntry[] = [];
  const expired: SuppressionFileEntry[] = [];
  const warnings: string[] = [];
  for (const entry of all) {
    if (entry.expires && now > expiryTime(entry.expires)) {
      expired.push(entry);
      warnings.push(
        `Suppression for ${entry.ruleId} in ${entry.file} expired on ${entry.expires} and is ignored`
      );
    } else {
      entries.push(entry);
    }
  }
  return { entries, expired, warnings };
}

/** Serialises a suppression file in the canonical (2-space, trailing newline) form. */
export function formatSuppressionFile(entries: SuppressionFileEntry[]): string {
  const data: SuppressionFile = {
    version: SUPPRESSION_FILE_VERSION,
    suppressions: entries,
  };
  return `${JSON.stringify(data, null, 2)}\n`;
}

/**
 * Returns new suppression-file text after applying `mutate` to all entries
 * (expired ones included, order preserved). `jsonText` undefined or blank
 * starts a new file. Throws SuppressionFileError if the existing text is
 * invalid, so callers never overwrite a file they could not read.
 */
export function updateSuppressionFileText(
  jsonText: string | undefined,
  mutate: (entries: SuppressionFileEntry[]) => SuppressionFileEntry[]
): string {
  const existing =
    jsonText === undefined || jsonText.trim() === '' ? [] : parseAndValidate(jsonText);
  const next = mutate(existing);
  const problems: string[] = [];
  next.forEach((entry, i) => validateEntry(entry, i, problems));
  if (problems.length > 0) {
    throw new SuppressionFileError('Refusing to write invalid suppression file', problems);
  }
  return formatSuppressionFile(next);
}
