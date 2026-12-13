/** Pure playground logic (plan 1b Task 5): no DOM, no engine imports. */
import { isPartialScanWarning } from '../../../core/src/parser/partialScanWarning';
import { findingMessage } from '../lib/finding-message';
import type { DirectiveWarning, Level, ParserWarning, ScanOutcome } from '../lib/types';

export const MAX_BYTES = 5_000_000;
export const TIME_LIMIT_MS = 5000;
/** The time limit of a sanitise request while the worker has not yet loaded the sanitiser module: the download is included. */
export const SANITIZE_LOAD_LIMIT_MS = 20_000;

export type { Level };

export interface UiFinding {
  ruleId: string;
  level: Level;
  message: string;
  /** 1-based; 0 means no location. */
  line: number;
}

const RANK: Record<Level, number> = { error: 0, warning: 1, info: 2 };

/** Engine lines are 0-based; the UI's are 1-based. Sorted by level, then line. */
export function toUiFindings(outcome: ScanOutcome): UiFinding[] {
  return outcome.findings
    .map((x) => ({ ruleId: x.ruleId, level: x.level, message: findingMessage(x.ruleId, x.message), line: x.loc ? x.loc.startLine + 1 : 0 }))
    .sort((a, b) => RANK[a.level] - RANK[b.level] || a.line - b.line);
}

/** "2 errors, 1 warning, 1 info": the levels present, worst first. */
function counts(f: readonly UiFinding[]): string {
  const n = (l: Level) => f.filter((x) => x.level === l).length;
  const parts: string[] = [];
  const e = n('error');
  const w = n('warning');
  const i = n('info');
  if (e) parts.push(`${e} ${e === 1 ? 'error' : 'errors'}`);
  if (w) parts.push(`${w} ${w === 1 ? 'warning' : 'warnings'}`);
  if (i) parts.push(`${i} info`);
  return parts.join(', ');
}

export function summary(f: UiFinding[]): string {
  if (f.length === 0) return 'No findings.';
  return `${f.length} ${f.length === 1 ? 'finding' : 'findings'}: ${counts(f)}`;
}

/**
 * Offsets of a 1-based line for `setSelectionRange`, excluding the line break
 * (so CRLF-safe). A line past the end, or a trailing newline's phantom line,
 * gives an empty range at the end of the text.
 */
export function lineRange(text: string, line: number): [number, number] {
  if (line < 1) return [0, 0];
  let start = 0;
  for (let n = 1; start < text.length; n++) {
    let end = text.indexOf('\n', start);
    const next = end < 0 ? text.length : end + 1;
    if (end < 0) end = text.length;
    else if (end > start && text.charAt(end - 1) === '\r') end--;
    if (n === line) return [start, end];
    start = next;
  }
  return [text.length, text.length];
}

/**
 * The findings of each 1-based line, worst level first (ties keep their order), for the
 * gutter marks and their popups: a line's first finding gives its mark. Line 0 (no location) is left out.
 */
export function findingsByLine(f: readonly UiFinding[]): Map<number, UiFinding[]> {
  const m = new Map<number, UiFinding[]>();
  for (const x of [...f].sort((a, b) => RANK[a.level] - RANK[b.level])) {
    if (x.line < 1) continue;
    const on = m.get(x.line);
    if (on) on.push(x);
    else m.set(x.line, [x]);
  }
  return m;
}

/**
 * The line filter's note on how many of a line's findings the list shows: "6 findings",
 * "2 findings, 1 hidden by the severity filter", "2 findings, all hidden by the severity filter".
 */
export function lineNote(total: number, shown: number): string {
  const n = `${total} ${total === 1 ? 'finding' : 'findings'}`;
  if (shown >= total) return n;
  if (shown > 0) return `${n}, ${total - shown} hidden by the severity filter`;
  return `${n}, ${total === 1 ? '' : 'all '}hidden by the severity filter`;
}

/** A gutter mark's description, its line's findings in full: "error NET-SEC-004: Plaintext password … warning …". */
export function lineDescription(f: readonly UiFinding[]): string {
  return f.map((x) => `${x.level} ${x.ruleId}: ${x.message}`).join(' ');
}

/** A gutter mark's accessible name: "Line 12: 1 error, 1 warning. Show findings". */
export function markLabel(line: number, f: readonly UiFinding[]): string {
  return `Line ${line}: ${counts(f)}. Show findings`;
}

const HOSTNAME = /^\s*(?:set\s+(?:[\w-]+\s+)*?)?(?:hostname|host-name|system name)(?![\w-])/im;
/** Cumulus is checked at the /etc/network/interfaces level, which never names the host: its stanzas stand in for the hostname line. */
const STANZA = /^\s*(?:auto|iface)\s+\S/m;

/**
 * Heuristic (ruling C8): a config under 20 non-blank lines, or without a
 * hostname line, is probably a fragment. A hostname line may be in set form
 * (`set system host-name`, `set deviceconfig system hostname`); `name-server`
 * is not one. Cumulus Linux counts `auto`/`iface` stanzas instead. A set-form
 * config (every statement starts with `set `) with a hostname line is
 * complete however short it is: it has one statement per line.
 */
export function looksPartial(text: string, vendorId: string): boolean {
  const nonBlank = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '');
  const named = vendorId === 'cumulus-linux' ? STANZA.test(text) : HOSTNAME.test(text);
  if (!named) return true;
  const statements = nonBlank.filter((l) => !l.startsWith('#'));
  const setForm = statements.length > 0 && statements.every((l) => l.startsWith('set '));
  return !setForm && nonBlank.length < 20;
}

export type Banner = 'experimental' | 'uncertain' | 'partial';

export function banners(o: { tier: 'tier1' | 'experimental'; confidence: 'high' | 'low' | 'none'; partial: boolean }): Banner[] {
  const b: Banner[] = [];
  if (o.tier === 'experimental') b.push('experimental');
  if (o.confidence !== 'high') b.push('uncertain');
  if (o.partial) b.push('partial');
  return b;
}

export type Confidence = 'high' | 'low' | 'none';

/**
 * Outcomes from older engine releases have no `confidence`, `parserWarnings`,
 * `directiveWarnings` or `suppressed`. The one place the playground defaults them: 'high', [], [] and 0.
 */
export function outcomeDefaults(o: ScanOutcome): {
  confidence: Confidence;
  parserWarnings: ParserWarning[];
  directiveWarnings: DirectiveWarning[];
  suppressed: number;
} {
  return {
    confidence: o.confidence ?? 'high',
    parserWarnings: o.parserWarnings ?? [],
    directiveWarnings: o.directiveWarnings ?? [],
    suppressed: o.suppressed ?? 0,
  };
}

/** The status-line note for findings hidden by inline comments; '' when none. */
export function suppressedNote(count: number): string {
  if (count < 1) return '';
  return count === 1 ? '1 finding suppressed by an inline comment' : `${count} findings suppressed by inline comments`;
}

/** The banners above a checked config's findings, in display order. */
export function bannersFor(o: ScanOutcome, tier: 'tier1' | 'experimental', text: string): Banner[] {
  return banners({ tier, confidence: outcomeDefaults(o).confidence, partial: looksPartial(text, o.vendor?.id ?? '') });
}

/** The Experimental banner's corpus sentence (site design 3.2); the count comes from the site data. */
export function testedOn(deviceFiles: number | undefined): string {
  if (!deviceFiles) return 'It has not been tested on public configs yet.';
  return `It has been tested on ${deviceFiles} public ${deviceFiles === 1 ? 'config' : 'configs'}.`;
}

/**
 * The text of one parser warning after its code: the engine's message, which
 * tells the cases of one code apart (a guessed banner from another
 * unterminated block); "line 3" or "lines 1, 3" from an older engine.
 */
export function parserWarningText(w: ParserWarning): string {
  if (w.message) return w.message;
  return `${w.lines.length === 1 ? 'line' : 'lines'} ${w.lines.join(', ')}`;
}

/** How many distinct lines the parser warnings name. */
export function skippedLines(warnings: readonly ParserWarning[]): number {
  return new Set(warnings.flatMap((w) => w.lines)).size;
}

export type CheckState =
  | { kind: 'empty' }
  | { kind: 'unscanned' }
  | { kind: 'too-large' }
  | { kind: 'unknown-vendor'; reason: string }
  | { kind: 'unsupported-format'; reason: string }
  | { kind: 'no-statements' }
  | { kind: 'results'; findings: UiFinding[] }
  | { kind: 'no-findings'; platformName: string }
  | { kind: 'timed-out' }
  | { kind: 'crash'; error: string }
  | { kind: 'engine-failed' };

/** Empty or too large: answered without running the engine. null means run it. */
export function precheck(text: string): CheckState | null {
  if (text.trim() === '') return { kind: 'empty' };
  // Every UTF-16 unit is at most 3 UTF-8 bytes, so only measure when it could matter.
  if (text.length * 3 > MAX_BYTES && new TextEncoder().encode(text).length > MAX_BYTES) return { kind: 'too-large' };
  return null;
}

export function stateFor(outcome: ScanOutcome, platformName: string): CheckState {
  if (outcome.vendor === null) {
    const reason = outcome.reason;
    // Released engines report recognized but unsupported input through the detection reason.
    const unsupported = reason.includes('not yet supported') || reason.startsWith('XML configuration not recognised');
    return { kind: unsupported ? 'unsupported-format' : 'unknown-vendor', reason };
  }
  const { parserWarnings } = outcomeDefaults(outcome);
  const unsupported = parserWarnings.find((w) => w.code === 'UNSUPPORTED_FORMAT');
  if (unsupported) return { kind: 'unsupported-format', reason: unsupported.message ?? '' };
  if (outcome.hasConfigurationStatements === false &&
      !parserWarnings.some(({ code }) => isPartialScanWarning(code))) {
    return { kind: 'no-statements' };
  }
  const findings = toUiFindings(outcome);
  return findings.length === 0 ? { kind: 'no-findings', platformName } : { kind: 'results', findings };
}

/**
 * The engine worker's URL: the sanitiser module's URL, when the build made one, goes in the
 * `sanitize` parameter (src/play/worker.ts reads it at start and reports `sanitize: true`).
 */
export function engineWorkerUrl(engineUrl: string, sanitizeUrl?: string): string {
  return sanitizeUrl ? `${engineUrl}?sanitize=${encodeURIComponent(sanitizeUrl)}` : engineUrl;
}
