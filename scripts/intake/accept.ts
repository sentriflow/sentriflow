#!/usr/bin/env bun
// The maintainer's accept step for a share-config submission (gecko#60 Task 11, decision 0024).
//
//   gh issue view <n> --json body -q .body | bun scripts/intake/accept.ts --issue <n> --vendor <id>
//
// Writes the pasted config as tests/fixtures/community/<vendor>/<n>.cfg (LF, one final newline) and
// its entry in tests/fixtures/community/index.json, or refuses and writes nothing. It refuses unless
// the body is the form and its config extracts, both Confirm boxes are ticked, the vendor id is a
// platform the form offers, the sanitiser would replace nothing in the version answer (it goes into
// index.json) and nothing more in the config (with that
// vendor, and the detected one when detection is confident), and neither the file nor the issue is
// already accepted. It does not run gitleaks (scripts/intake/check-file.ts does), commit, or touch
// the issue: docs/config-intake.md is the whole procedure.
//
// The body is untrusted text. Nothing here prints any of it: messages hold fixed text, category
// names, counts and line numbers.

import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isValidVendor } from '@sentriflow/core';
import { extractSubmission } from './extract';
import { CONFIRM_BOXES, CONFIRM_TICKED, FORM_LABEL, formHeading } from './form';
import { platformNameFor, sanitiserResidual } from './scan-issue';

/** The submission is not accepted as it stands, or the command was used wrongly. Nothing was written. */
export class AcceptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AcceptError';
  }
}

/** Where accepted configs live, relative to the repository root. corpus.json's `community` source reads it. */
export const COMMUNITY_DIR = 'tests/fixtures/community';
export const COMMUNITY_LICENSE = 'CC0-1.0';

export interface CommunityEntry {
  /** `<vendor>/<issue>.cfg`, relative to COMMUNITY_DIR. */
  file: string;
  issue: number;
  vendor: string;
  /** The form's "Software version" answer. */
  version: string;
  license: typeof COMMUNITY_LICENSE;
  /** The day it was accepted, YYYY-MM-DD. */
  accepted: string;
}

export interface CommunityIndex {
  configs: CommunityEntry[];
}

const DATE = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$/;
const VERSION_MAX = 100;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isIssue = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n > 0;
const entryFile = (vendor: string, issue: number): string => `${vendor}/${issue}.cfg`;

/** Validates index.json; throws AcceptError on the first problem. */
export function parseIndex(raw: unknown): CommunityIndex {
  if (!isRecord(raw) || !Array.isArray(raw['configs'])) throw new AcceptError('the index must be { "configs": [...] }');
  const configs = raw['configs'].map((e: unknown, i): CommunityEntry => {
    const where = `index entry ${i + 1}`;
    if (!isRecord(e)) throw new AcceptError(`${where} is not an object`);
    const { file, issue, vendor, version, license, accepted } = e;
    if (!isIssue(issue)) throw new AcceptError(`${where}: "issue" must be a positive whole number`);
    if (typeof vendor !== 'string' || !isValidVendor(vendor)) throw new AcceptError(`${where}: "vendor" must be a platform id`);
    if (file !== entryFile(vendor, issue)) throw new AcceptError(`${where}: "file" must be <vendor>/<issue>.cfg`);
    if (typeof version !== 'string') throw new AcceptError(`${where}: "version" must be text`);
    if (license !== COMMUNITY_LICENSE) throw new AcceptError(`${where}: "license" must be ${COMMUNITY_LICENSE}`);
    if (typeof accepted !== 'string' || !DATE.test(accepted)) throw new AcceptError(`${where}: "accepted" must be a YYYY-MM-DD date`);
    return { file, issue, vendor, version, license, accepted };
  });
  return { configs };
}

/** The text index.json holds: two-space JSON, entries sorted by file, one final newline. */
export const formatIndex = (index: CommunityIndex): string =>
  `${JSON.stringify({ configs: [...index.configs].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0)) }, null, 2)}\n`;

const readIndex = (path: string): CommunityIndex => {
  if (!existsSync(path)) throw new AcceptError(`there is no index at ${COMMUNITY_DIR}/index.json: run from the repository root`);
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new AcceptError('the index is not JSON');
  }
  return parseIndex(raw);
};

/** Whether the form's own Confirm section (the last field, so the last such heading) has every box ticked and nothing else. */
function confirmed(body: string): boolean {
  const lines = body.replace(/\r\n?/g, '\n').split('\n');
  const heading = formHeading(FORM_LABEL.confirm);
  let at = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if ((lines[i] ?? '').trimEnd() === heading) {
      at = i;
      break;
    }
  }
  if (at < 0) return false;
  const answer = lines.slice(at + 1).filter((l) => l.trim() !== '');
  return answer.length === CONFIRM_BOXES && answer.every((l) => CONFIRM_TICKED.test(l));
}

/** "secret: 1 (line 3); public-ipv4: 2 (lines 6, 9)": categories, counts and lines, never values. */
const describeResidual = (residual: ReturnType<typeof sanitiserResidual>): string =>
  Object.entries(residual)
    .map(([category, r]) => `${category}: ${r?.count ?? 0} (line${(r?.lines.length ?? 0) === 1 ? '' : 's'} ${(r?.lines ?? []).join(', ')})`)
    .join('; ');

/**
 * Accepts a share-config submission: writes `<vendor>/<issue>.cfg` under `root`/COMMUNITY_DIR and its
 * index entry, and returns the file (relative to COMMUNITY_DIR). Throws AcceptError, having written
 * nothing, when the submission is not accepted as it stands.
 */
export function acceptSubmission(body: string, issue: number, vendor: string, today: string, root: string): { file: string } {
  if (!isIssue(issue)) throw new AcceptError('the issue number must be a positive whole number');
  if (!DATE.test(today)) throw new AcceptError('the date must be YYYY-MM-DD');
  const platform = isValidVendor(vendor) ? platformNameFor(vendor) : undefined;
  if (platform === undefined) throw new AcceptError('the vendor is not a platform id the form offers (see packages/rules-default/content/vendors.yaml)');

  const dir = join(root, COMMUNITY_DIR);
  const indexPath = join(dir, 'index.json');
  const index = readIndex(indexPath);

  const extracted = extractSubmission(body);
  if (!extracted.ok) throw new AcceptError(`the config could not be read from the form (${extracted.reason})`);
  if (!confirmed(body)) throw new AcceptError(`the form's ${CONFIRM_BOXES} Confirm boxes are not all ticked`);
  const version = extracted.version;
  if (version === '' || version.includes('\n') || version.length > VERSION_MAX) {
    throw new AcceptError(`the software version must be one line of 1 to ${VERSION_MAX} characters`);
  }
  // the version answer goes into index.json, which is published too
  const versionResidual = sanitiserResidual(version, platform);
  if (Object.keys(versionResidual).length > 0) {
    throw new AcceptError(`the sanitiser would replace values in the software version answer: ${describeResidual(versionResidual)}`);
  }
  if (extracted.config.includes('\u0000')) throw new AcceptError('the config holds a NUL character');

  const residual = sanitiserResidual(extracted.config, platform);
  if (Object.keys(residual).length > 0) {
    throw new AcceptError(`the sanitiser would still replace values in the config: ${describeResidual(residual)}`);
  }

  const file = entryFile(vendor, issue);
  const target = join(dir, vendor, `${issue}.cfg`);
  if (existsSync(target)) throw new AcceptError(`${COMMUNITY_DIR}/${file} exists already`);
  if (index.configs.some((c) => c.issue === issue)) throw new AcceptError(`issue ${issue} is already accepted`);

  const text = `${extracted.config.replace(/\n+$/, '')}\n`;
  const entry: CommunityEntry = { file, issue, vendor, version, license: COMMUNITY_LICENSE, accepted: today };
  const indexText = formatIndex({ configs: [...index.configs, entry] });

  const madeDir = !existsSync(join(dir, vendor));
  mkdirSync(join(dir, vendor), { recursive: true });
  writeFileSync(target, text, { flag: 'wx' });
  const temp = `${indexPath}.tmp`;
  try {
    // a .tmp left by an earlier run that crashed is only a partial index: replace it
    rmSync(temp, { force: true });
    writeFileSync(temp, indexText, { flag: 'wx' });
    renameSync(temp, indexPath);
  } catch (error) {
    rmSync(temp, { force: true });
    rmSync(target, { force: true });
    if (madeDir) rmSync(join(dir, vendor), { recursive: true, force: true });
    throw error;
  }
  return { file };
}

// ---------------------------------------------------------------------------------------------
// The command

const REPO_ROOT = join(import.meta.dir, '..', '..');
const USAGE = 'usage: bun scripts/intake/accept.ts --issue <n> --vendor <id> [--root <repository root>] < body.txt';

function parseCommand(argv: readonly string[]): { issue: number; vendor: string; root: string } {
  let issue: number | undefined;
  let vendor: string | undefined;
  let root = REPO_ROOT;
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (value === undefined) throw new AcceptError(USAGE);
    if (flag === '--issue' && /^[1-9]\d{0,8}$/.test(value)) issue = Number(value);
    else if (flag === '--vendor') vendor = value;
    else if (flag === '--root') root = value;
    else throw new AcceptError(USAGE);
  }
  if (issue === undefined || vendor === undefined) throw new AcceptError(USAGE);
  return { issue, vendor, root };
}

async function main(): Promise<void> {
  const { issue, vendor, root } = parseCommand(process.argv.slice(2));
  const body = await Bun.stdin.text();
  const { file } = acceptSubmission(body, issue, vendor, new Date().toISOString().slice(0, 10), root);
  process.stdout.write(`Accepted: ${COMMUNITY_DIR}/${file}, and its entry in index.json.\n`);
}

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    if (error instanceof AcceptError) {
      process.stderr.write(`Not accepted: ${error.message}.\n`);
    } else {
      const name = error instanceof Error && /^[A-Za-z]{1,64}$/.test(error.constructor.name) ? error.constructor.name : 'Error';
      process.stderr.write(`The accept step could not finish (${name}).\n`);
    }
    process.exit(1);
  }
}
