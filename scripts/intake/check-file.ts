#!/usr/bin/env bun
// gitleaks on one config file, as the share-config intake workflow runs it (gecko#60 Task 11):
//
//   bun scripts/intake/check-file.ts tests/fixtures/community/<vendor>/<n>.cfg
//
// A bare `gitleaks dir <file>` can skip a file without a word when its first bytes sniff as binary.
// So the file is laid out as the workflow lays out a submission (scanFileText: a fixed header line,
// the config, a separator line, a fresh canary) in a temporary folder, gitleaks from PATH scans it
// with the workflow's flags, and the report must hold the canary, or the check fails as incomplete.
//
// Prints counts, gitleaks rule ids and line numbers only; never a value (gitleaks runs with
// --redact, and only RuleID and StartLine are read from its report). Exits 0 when gitleaks found
// nothing, 1 on a finding, an incomplete scan or any error.

import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeCanary, readGitleaksReport, scanFileText, type ScanResult } from './scan-issue';

/** The check could not tell whether the file is clean. */
export class CheckFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CheckFileError';
  }
}

const REPO_ROOT = join(import.meta.dir, '..', '..');

/**
 * The flags .github/workflows/share-config-intake.yml passes to `gitleaks dir <scan file>`, in its
 * order, before `--report-path` (tests/intake/check-file.test.ts compares them). The config path is
 * relative to the repository root, where gitleaks runs.
 */
export const GITLEAKS_FLAGS: readonly string[] = [
  '--config',
  'scripts/intake/gitleaks.toml',
  '--ignore-gitleaks-allow',
  '--redact',
  '--no-banner',
  '--no-color',
  '--log-level',
  'error',
  '--exit-code',
  '0',
  '--report-format',
  'json',
];

/** The findings of a gitleaks report on scanFileText(config, canary), on lines of `config`; throws CheckFileError when the canary is missing. */
export function checkReport(config: string, report: unknown): ScanResult['gitleaks'] {
  const { findings, canary } = readGitleaksReport(report, config.split('\n').length);
  if (!canary) throw new CheckFileError('scan incomplete: gitleaks did not report the canary line, so it may not have read the file');
  return findings;
}

/** "- generic-api-key: lines 2, 5", one line per rule. */
const describeFindings = (findings: ScanResult['gitleaks']): string[] => {
  const byRule = new Map<string, number[]>();
  for (const f of findings) byRule.set(f.rule, [...(byRule.get(f.rule) ?? []), f.line]);
  return [...byRule].map(([rule, lines]) => `- ${rule}: line${lines.length === 1 ? '' : 's'} ${lines.join(', ')}`);
};

function main(argv: readonly string[]): number {
  const path = argv[0];
  if (argv.length !== 1 || path === undefined) throw new CheckFileError('usage: bun scripts/intake/check-file.ts <file>');
  const buf = readFileSync(path);
  if (buf.includes(0)) throw new CheckFileError('the file holds a NUL byte: it is not a text config');
  // the file's lines, as accept.ts writes them: LF, and the final newline is the end of the last line
  const config = buf.toString('utf8').replace(/\r\n?/g, '\n').replace(/\n$/, '');
  const gitleaks = Bun.which('gitleaks');
  if (!gitleaks) throw new CheckFileError('gitleaks is not on PATH');

  const temp = mkdtempSync(join(tmpdir(), 'sf-check-file-'));
  try {
    const scanFile = join(temp, 'config.txt');
    const reportFile = join(temp, 'gitleaks.json');
    writeFileSync(scanFile, scanFileText(config, makeCanary()), { mode: 0o600 });
    const proc = Bun.spawnSync([gitleaks, 'dir', scanFile, ...GITLEAKS_FLAGS, '--report-path', reportFile], { cwd: REPO_ROOT, stdout: 'ignore', stderr: 'ignore' });
    if (proc.exitCode !== 0 || !existsSync(reportFile)) throw new CheckFileError('the check could not finish: gitleaks did not write a report');
    let report: unknown;
    try {
      report = JSON.parse(readFileSync(reportFile, 'utf8'));
    } catch {
      throw new CheckFileError('the gitleaks report is not JSON');
    }
    const findings = checkReport(config, report);
    if (findings.length === 0) {
      process.stdout.write('gitleaks: no findings (scan complete).\n');
      return 0;
    }
    process.stdout.write(`gitleaks: ${findings.length} finding${findings.length === 1 ? '' : 's'} (scan complete). Do not accept the file as it stands.\n`);
    for (const line of describeFindings(findings)) process.stdout.write(`${line}\n`);
    return 1;
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    if (error instanceof CheckFileError) process.stderr.write(`gitleaks: ${error.message}.\n`);
    else {
      const name = error instanceof Error && /^[A-Za-z]{1,64}$/.test(error.constructor.name) ? error.constructor.name : 'Error';
      process.stderr.write(`gitleaks: the check could not finish (${name}).\n`);
    }
    process.exitCode = 1;
  }
}
