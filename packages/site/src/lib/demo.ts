/**
 * The home-page demonstration (site design 4.3): the engine is run on the
 * sample config at build time, the same way the CLI does it (detect the
 * vendor, keep the rules that apply to it, parse, run). Nothing is written by
 * hand; test/site.test.ts compares the built page with the real CLI output.
 */
import {
  RuleEngine,
  SchemaAwareParser,
  detectVendorWithConfidence,
  ruleAppliesToVendor,
} from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { repoPath } from './repo';

/** Sample config, relative to the repository root. */
const SAMPLE = 'tests/fixtures/site/edge-rtr-01.cfg';

export type Level = 'error' | 'warning' | 'info';

export interface DemoFinding {
  ruleId: string;
  level: Level;
  /** 1-based line, as the CLI prints it. */
  line: number;
  message: string;
}

export interface HomeDemo {
  file: string;
  vendor: string;
  lines: string[];
  findings: DemoFinding[];
}

/** One line of the CLI's `-f human` output, split so the page can colour it. */
export type TranscriptLine =
  | { kind: 'command'; text: string }
  | { kind: 'note'; text: string }
  | { kind: 'text'; text: string }
  | { kind: 'finding'; location: string; level: Level; message: string; ruleId: string }
  | { kind: 'summary'; text: string };

export class DemoError extends Error {
  override name = 'DemoError';
}

interface Scan {
  file: string;
  vendor: { id: string; name: string };
  lines: string[];
  /** Failed results in engine order, which is the order the CLI prints. */
  findings: DemoFinding[];
}

let cached: Promise<Scan> | undefined;

function isLevel(value: string): value is Level {
  return value === 'error' || value === 'warning' || value === 'info';
}

async function scan(): Promise<Scan> {
  const path = repoPath(SAMPLE);
  const content = await readFile(path, 'utf8');
  const detection = detectVendorWithConfidence(content);
  const vendor = detection.vendor;
  if (!vendor) throw new DemoError(`${SAMPLE}: vendor not detected (${detection.reason})`);

  const rules = allRules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
  const nodes = new SchemaAwareParser({ vendor }).parse(content);
  const findings: DemoFinding[] = [];
  for (const r of new RuleEngine().run(nodes, rules)) {
    if (r.passed) continue;
    if (!isLevel(r.level)) throw new DemoError(`${r.ruleId}: unexpected level ${String(r.level)}`);
    // loc is 0-based; the CLI prints line 0 when a finding has no location.
    findings.push({ ruleId: r.ruleId, level: r.level, line: r.loc ? r.loc.startLine + 1 : 0, message: r.message });
  }
  // Build rule (site design 4.3): the page must never show a demonstration
  // that no longer finds anything worth showing.
  if (!findings.some((f) => f.level === 'error')) {
    throw new DemoError(`${SAMPLE} no longer produces an error finding; update the sample`);
  }

  const lines = content.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
  return { file: basename(path), vendor: { id: vendor.id, name: vendor.name }, lines, findings };
}

function getScan(): Promise<Scan> {
  cached ??= scan();
  return cached;
}

export async function getHomeDemo(): Promise<{
  file: string;
  vendor: string;
  lines: string[];
  findings: Array<{ ruleId: string; level: 'error' | 'warning' | 'info'; line: number; message: string }>;
}> {
  const s = await getScan();
  return { file: s.file, vendor: s.vendor.name, lines: [...s.lines], findings: s.findings.map((f) => ({ ...f })) };
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/** Severity counts as the CLI words them: "7 errors, 11 warnings, 1 info". */
export function countLevels(findings: readonly DemoFinding[]): Record<Level, number> {
  const counts: Record<Level, number> = { error: 0, warning: 0, info: 0 };
  for (const f of findings) counts[f.level]++;
  return counts;
}

/**
 * The CLI's `sentriflow -f human <file>` output for the sample, line by line,
 * with the file path shortened to its name. Mirrors packages/cli/src/human.ts;
 * the site test fails if the two drift apart.
 */
export async function getCliTranscript(): Promise<TranscriptLine[]> {
  const s = await getScan();
  const out: TranscriptLine[] = [
    { kind: 'command', text: `sentriflow -f human ${s.file}` },
    { kind: 'note', text: `Detected vendor: ${s.vendor.name} (${s.vendor.id})` },
    { kind: 'text', text: s.file },
  ];
  for (const f of s.findings) {
    out.push({ kind: 'finding', location: `${f.line}:1`.padEnd(8), level: f.level, message: f.message, ruleId: f.ruleId });
  }
  const c = countLevels(s.findings);
  const parts = [
    c.error ? plural(c.error, 'error') : '',
    c.warning ? plural(c.warning, 'warning') : '',
    c.info ? `${c.info} info` : '',
  ].filter(Boolean);
  out.push({ kind: 'text', text: '' });
  out.push({ kind: 'summary', text: `✖ ${plural(s.findings.length, 'problem')} (${parts.join(', ')})` });
  return out;
}
