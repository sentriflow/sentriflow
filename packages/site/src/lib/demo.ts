/**
 * The home-page demonstration (site design 4.3). The engine is run on the
 * sample config by scripts/site-data/home.ts, the same way the CLI does it;
 * this module only reads the result from the site data file. Nothing is
 * written by hand; test/site.test.ts compares the built page with the real CLI
 * output.
 */
import { getSiteData } from './data';
import type { DemoFinding, Level } from './types';

export type { DemoFinding, Level };

/** One line of the CLI's `-f human` output, split so the page can colour it. */
export type TranscriptLine =
  | { kind: 'command'; text: string }
  | { kind: 'note'; text: string }
  | { kind: 'text'; text: string }
  | { kind: 'finding'; location: string; level: Level; message: string; ruleId: string }
  | { kind: 'summary'; text: string };

interface Scan {
  file: string;
  vendor: { id: string; name: string };
  lines: string[];
  findings: DemoFinding[];
}

function getScan(): Scan {
  const home = getSiteData().home;
  return { file: home.file, vendor: { id: home.vendorId, name: home.vendorName }, lines: home.lines, findings: home.findings };
}

export async function getHomeDemo(): Promise<{
  file: string;
  vendor: string;
  lines: string[];
  findings: Array<{ ruleId: string; level: 'error' | 'warning' | 'info'; line: number; message: string }>;
}> {
  const s = getScan();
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
  const s = getScan();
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
