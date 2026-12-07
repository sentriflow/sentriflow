/**
 * Per-file corpus analysis, aggregation and the markdown report.
 * Pure apart from timing; the CLI wrapper is run.ts.
 */

import {
  ConfigDocument,
  SchemaAwareParser,
  detectVendorWithConfidence,
  getVendor,
  isAbortedRuleResult,
  scanDocument,
  type ConfigNode,
  type IRule,
} from '@sentriflow/core';
import type { SetKind } from './manifest';

export interface FileMeta {
  source: string;
  set: string;
  /** Path relative to the source repository root. */
  path: string;
  kind: SetKind;
  /** Expected vendor id, or 'unsupported'. */
  vendor: string;
}

export interface ParseRecord {
  ms: number;
  /** Error message when parse() threw, otherwise null. */
  crashed: string | null;
  /** Parser warning code -> number of warnings. */
  warnings: Record<string, number>;
  format?: string;
  nodes: number;
}

export interface RulesRecord {
  ms: number;
  /** Rule id -> number of failed results. */
  findings: Record<string, number>;
  /** Rule id -> number of times check() threw or a JSON rule's evaluation aborted. */
  errors: Record<string, number>;
}

/** Constructs tracked for the decision 0013 review trigger (#47, #46, #64). */
export interface FeatureFlags {
  /** A `banner` command (IOS-style delimited text block). */
  banner: boolean;
  /** A brace block opened and closed on one line, e.g. `system { host-name r1; }`. */
  oneLineBrace: boolean;
  /** `deactivate`/`delete` set commands or `inactive:` brace-format prefixes. */
  inactive: boolean;
}

export interface FileRecord extends FileMeta {
  lines: number;
  features: FeatureFlags;
  detected: string | null;
  confidence: 'high' | 'low' | 'none';
  detectionCorrect: boolean;
  /** Absent for 'unsupported' files (detection only). */
  parse?: ParseRecord;
  rules?: RulesRecord;
}

export interface RuleInfo {
  id: string;
  vendor: string;
  /** Reachable from rules-default `allRules` (i.e. shipped today). */
  exported: boolean;
  level: string;
}

/** A source in the report: where its files came from (`repo` and `commit`, or a repo-relative `path`) and how many were read. */
export type SourceStatus = {
  id: string;
  license: string;
  status: 'ok' | 'failed';
  error?: string;
  files: number;
} & ({ repo: string; commit: string } | { path: string });

export interface CorpusReport {
  generatedAt: string;
  engineCommit: string;
  sources: SourceStatus[];
  rules: RuleInfo[];
  /** Vendor id -> ids of the rules run on that vendor's files. */
  ruleSets: Record<string, string[]>;
  files: FileRecord[];
}

const RULE_ERROR_PREFIX = 'Rule execution error';

export function countLines(text: string): number {
  if (text === '') return 0;
  const lines = text.split(/\r?\n/);
  if (lines[lines.length - 1] === '') lines.pop();
  return lines.length;
}

const BANNER_RE = /^banner\s+\S+/m;
// A statement before the brace is required, so a Junos CLI context line
// captured with the configuration (`{master:0}`, `{primary:node0}`) does not count.
const ONE_LINE_BRACE_RE = /^(?![ \t]*#)[ \t]*[^\s{}][^\n{}]*\{[^\n{}]*\}[ \t]*;?[ \t]*$/m;
const INACTIVE_RE = /^(?:deactivate|delete)\s+\S|^\s*inactive:\s/m;

export function detectFeatures(text: string): FeatureFlags {
  return {
    banner: BANNER_RE.test(text),
    oneLineBrace: ONE_LINE_BRACE_RE.test(text),
    inactive: INACTIVE_RE.test(text),
  };
}

const countNodes = (nodes: readonly ConfigNode[]): number => {
  let n = 0;
  const stack = [...nodes];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node) break;
    n++;
    stack.push(...node.children);
  }
  return n;
};

const bump = (map: Record<string, number>, key: string, by = 1): void => {
  map[key] = (map[key] ?? 0) + by;
};

/**
 * Detect, parse with the expected vendor and run `rules` on one file. The parse is timed on its own,
 * then the rules run through scanDocument (the given list as is, no suppressions).
 */
export function analyzeFile(meta: FileMeta, text: string, rules: IRule[]): FileRecord {
  const detection = detectVendorWithConfidence(text);
  const detected = detection.vendor?.id ?? null;
  const record: FileRecord = {
    ...meta,
    lines: countLines(text),
    features: detectFeatures(text),
    detected,
    confidence: detection.confidence,
    detectionCorrect: meta.vendor === 'unsupported' ? detected === null : detected === meta.vendor,
  };
  if (meta.vendor === 'unsupported') return record;

  const vendor = getVendor(meta.vendor);
  const parser = new SchemaAwareParser({ vendor });
  const warnings: Record<string, number> = {};
  let nodes: ConfigNode[] = [];
  let crashed: string | null = null;
  let parseWarnings: ReturnType<typeof parser.getWarnings> = [];
  const t0 = performance.now();
  try {
    nodes = parser.parse(text);
    parseWarnings = parser.getWarnings();
    for (const w of parseWarnings) bump(warnings, w.code);
  } catch (err) {
    crashed = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  }
  record.parse = {
    ms: performance.now() - t0,
    crashed,
    warnings,
    format: parser.getInputFormat(),
    nodes: countNodes(nodes),
  };
  if (crashed !== null) return record;

  const findings: Record<string, number> = {};
  const errors: Record<string, number> = {};
  const t1 = performance.now();
  const doc = ConfigDocument.from({
    roots: nodes,
    text,
    vendor,
    inputFormat: parser.getInputFormat(),
    warnings: parseWarnings,
  });
  for (const result of scanDocument(doc, { rules: { forVendor: () => rules }, suppressions: false }).results) {
    if (result.passed) continue;
    if (result.message.startsWith(RULE_ERROR_PREFIX) || isAbortedRuleResult(result)) bump(errors, result.ruleId);
    else bump(findings, result.ruleId);
  }
  record.rules = { ms: performance.now() - t1, findings, errors };
  return record;
}

// ---------------------------------------------------------------------------
// Aggregation

export interface VendorSummary {
  vendor: string;
  kind: SetKind;
  files: number;
  lines: number;
  sources: number;
  detectionCorrect: number;
  detectionHigh: number;
  /** Parsed without a crash and without warnings. */
  parseClean: number;
  crashes: number;
  /** Warning code -> number of files with that warning. */
  warningFiles: Record<string, number>;
  /** Feature -> number of files containing it. */
  featureFiles: Record<keyof FeatureFlags, number>;
  parseMsP50: number;
  parseMsP95: number;
  findings: number;
  findingsExported: number;
  filesWithFindings: number;
}

const percentile = (values: number[], p: number): number => {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)] ?? 0;
};

const sum = (values: Iterable<number>): number => {
  let s = 0;
  for (const v of values) s += v;
  return s;
};

/** One summary per (vendor, kind), device before syntax, excluding 'unsupported'. */
export function summarizeVendors(records: FileRecord[], rules: RuleInfo[]): VendorSummary[] {
  const exported = new Set(rules.filter((r) => r.exported).map((r) => r.id));
  const groups = new Map<string, FileRecord[]>();
  for (const r of records) {
    if (r.vendor === 'unsupported') continue;
    const key = `${r.kind}\u0000${r.vendor}`;
    const list = groups.get(key);
    if (list) list.push(r);
    else groups.set(key, [r]);
  }
  const out: VendorSummary[] = [];
  for (const list of groups.values()) {
    const first = list[0];
    if (!first) continue;
    const warningFiles: Record<string, number> = {};
    let findings = 0;
    let findingsExported = 0;
    let filesWithFindings = 0;
    for (const r of list) {
      for (const code of Object.keys(r.parse?.warnings ?? {})) bump(warningFiles, code);
      const f = r.rules?.findings ?? {};
      const total = sum(Object.values(f));
      findings += total;
      if (total > 0) filesWithFindings++;
      for (const [id, n] of Object.entries(f)) if (exported.has(id)) findingsExported += n;
    }
    const times = list.flatMap((r) => (r.parse ? [r.parse.ms] : []));
    const featureFiles = { banner: 0, oneLineBrace: 0, inactive: 0 };
    for (const r of list) {
      if (r.features.banner) featureFiles.banner++;
      if (r.features.oneLineBrace) featureFiles.oneLineBrace++;
      if (r.features.inactive) featureFiles.inactive++;
    }
    out.push({
      vendor: first.vendor,
      kind: first.kind,
      files: list.length,
      lines: sum(list.map((r) => r.lines)),
      sources: new Set(list.map((r) => r.source)).size,
      detectionCorrect: list.filter((r) => r.detectionCorrect).length,
      detectionHigh: list.filter((r) => r.detectionCorrect && r.confidence === 'high').length,
      parseClean: list.filter(
        (r) => r.parse && r.parse.crashed === null && Object.keys(r.parse.warnings).length === 0
      ).length,
      crashes: list.filter((r) => r.parse?.crashed != null).length,
      warningFiles,
      featureFiles,
      parseMsP50: percentile(times, 50),
      parseMsP95: percentile(times, 95),
      findings,
      findingsExported,
      filesWithFindings,
    });
  }
  return out.sort((a, b) => (a.kind === b.kind ? a.vendor.localeCompare(b.vendor) : a.kind === 'device' ? -1 : 1));
}

export interface RuleSummary extends RuleInfo {
  /** Device files of the vendors this rule runs on. */
  applicableFiles: number;
  applicableLines: number;
  filesFired: number;
  findings: number;
  findingsPerKloc: number;
  errors: number;
}

/** Per-rule noise over device files only (snippets lack whole-device context). */
export function summarizeRules(
  records: FileRecord[],
  rules: RuleInfo[],
  ruleSets: Record<string, string[]>
): RuleSummary[] {
  const device = records.filter((r) => r.kind === 'device' && r.rules);
  return rules.map((info) => {
    const vendors = new Set(
      Object.entries(ruleSets)
        .filter(([, ids]) => ids.includes(info.id))
        .map(([v]) => v)
    );
    const applicable = device.filter((r) => vendors.has(r.vendor));
    const applicableLines = sum(applicable.map((r) => r.lines));
    let filesFired = 0;
    let findings = 0;
    let errors = 0;
    for (const r of applicable) {
      const n = r.rules?.findings[info.id] ?? 0;
      if (n > 0) filesFired++;
      findings += n;
      errors += r.rules?.errors[info.id] ?? 0;
    }
    return {
      ...info,
      applicableFiles: applicable.length,
      applicableLines,
      filesFired,
      findings,
      findingsPerKloc: applicableLines > 0 ? findings / (applicableLines / 1000) : 0,
      errors,
    };
  });
}

export interface RuleVendorCounts {
  /** Device files of this vendor the rule runs on. */
  applicableFiles: number;
  /** Device files with at least one finding from the rule. */
  filesFired: number;
  findings: number;
}

/** Per-rule counts split by vendor, over device files only. Rule id -> vendor -> counts. */
export function summarizeRulesByVendor(
  records: FileRecord[],
  rules: RuleInfo[],
  ruleSets: Record<string, string[]>
): Record<string, Record<string, RuleVendorCounts>> {
  const device = records.filter((r) => r.kind === 'device' && r.rules);
  const out: Record<string, Record<string, RuleVendorCounts>> = {};
  for (const info of rules) {
    const perVendor: Record<string, RuleVendorCounts> = {};
    for (const [vendor, ids] of Object.entries(ruleSets)) {
      if (!ids.includes(info.id)) continue;
      const applicable = device.filter((r) => r.vendor === vendor);
      let filesFired = 0;
      let findings = 0;
      for (const r of applicable) {
        const n = r.rules?.findings[info.id] ?? 0;
        if (n > 0) filesFired++;
        findings += n;
      }
      perVendor[vendor] = { applicableFiles: applicable.length, filesFired, findings };
    }
    out[info.id] = perVendor;
  }
  return out;
}

/** Tier 1 bar from decision 0013, plus a minimum sample size (docs/corpus-results.md rulings). */
export const TIER1_BAR = {
  parseClean: 0.99,
  detectionCorrect: 0.95,
  minFiles: 20,
  minSources: 2,
} as const;

export interface TierProposal {
  tier: 'Tier 1' | 'Experimental' | 'No corpus';
  reason: string;
}

const pct = (n: number, d: number): string => (d === 0 ? '–' : `${((100 * n) / d).toFixed(1)}%`);

export function proposeTier(device: VendorSummary | undefined, sourceCount: number): TierProposal {
  if (!device || device.files === 0) return { tier: 'No corpus', reason: 'no device configurations in the corpus' };
  const parse = device.parseClean / device.files;
  const detect = device.detectionCorrect / device.files;
  const misses: string[] = [];
  if (parse < TIER1_BAR.parseClean) misses.push(`parse clean ${pct(device.parseClean, device.files)} < 99%`);
  if (detect < TIER1_BAR.detectionCorrect) misses.push(`detection ${pct(device.detectionCorrect, device.files)} < 95%`);
  if (device.files < TIER1_BAR.minFiles || sourceCount < TIER1_BAR.minSources) {
    misses.push(`sample too small (${device.files} files from ${sourceCount} source${sourceCount === 1 ? '' : 's'})`);
  }
  if (misses.length > 0) return { tier: 'Experimental', reason: misses.join('; ') };
  return { tier: 'Tier 1', reason: 'meets the 0013 bar' };
}

// ---------------------------------------------------------------------------
// Markdown

const kloc = (lines: number): string => (lines / 1000).toFixed(1);
const perKloc = (n: number, lines: number): string => (lines === 0 ? '–' : (n / (lines / 1000)).toFixed(1));
const ms = (v: number): string => v.toFixed(v < 10 ? 2 : 1);
const fmtWarnings = (w: Record<string, number>): string =>
  Object.keys(w).length === 0
    ? '–'
    : Object.entries(w)
        .sort((a, b) => b[1] - a[1])
        .map(([code, n]) => `${code} (${n})`)
        .join(', ');

export const ALWAYS_FIRES = 0.9;
export const REVIEW_THRESHOLD_0002 = 0.2;
/** Rules with fewer applicable device files are listed as not assessed. */
export const MIN_FILES_FOR_RATE = 10;

export function renderMarkdown(report: CorpusReport): string {
  const out: string[] = [];
  const vendors = summarizeVendors(report.files, report.rules);
  const ruleStats = summarizeRules(report.files, report.rules, report.ruleSets);
  const device = vendors.filter((v) => v.kind === 'device');
  const syntax = vendors.filter((v) => v.kind === 'syntax');

  out.push(`Generated ${report.generatedAt} against engine commit \`${report.engineCommit}\`.`, '');
  out.push('### Sources', '');
  out.push('| Source | Repository | Commit | License | Files | Status |', '|---|---|---|---|---:|---|');
  for (const s of report.sources) {
    out.push(
      `| ${s.id} | ${'path' in s ? `this repository: \`${s.path}\`` : s.repo} | ${'path' in s ? '-' : `\`${s.commit.slice(0, 12)}\``} | ${s.license} | ${s.files} | ${
        s.status === 'ok' ? 'ok' : `failed: ${s.error ?? 'unknown'}`
      } |`
    );
  }

  out.push('', '### Per-vendor results: device configurations', '');
  out.push(
    '| Vendor | Files | kLOC | Sources | Detection correct | Parse clean | Crashes | Parser warnings (files) | Parse ms p50 / p95 | Findings/kLOC (shipped rules) | Findings/kLOC (all defined rules) | Tier |',
    '|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|'
  );
  for (const v of device) {
    const tier = proposeTier(v, v.sources);
    out.push(
      `| ${v.vendor} | ${v.files} | ${kloc(v.lines)} | ${v.sources} | ${pct(v.detectionCorrect, v.files)} | ${pct(
        v.parseClean,
        v.files
      )} | ${v.crashes} | ${fmtWarnings(v.warningFiles)} | ${ms(v.parseMsP50)} / ${ms(v.parseMsP95)} | ${perKloc(
        v.findingsExported,
        v.lines
      )} | ${perKloc(v.findings, v.lines)} | ${tier.tier}${tier.tier === 'Tier 1' ? '' : ` (${tier.reason})`} |`
    );
  }
  const covered = new Set(device.map((v) => v.vendor));
  const missing = Object.keys(report.ruleSets).filter((v) => !covered.has(v));
  if (missing.length > 0) out.push('', `No device configurations in the corpus: ${missing.sort().join(', ')}.`);

  out.push('', '### Per-vendor results: parser test snippets', '');
  out.push(
    'Snippets exercise syntax, not whole devices: detection is expected to be weaker and rule findings are not meaningful, so only parse and detection are shown.',
    ''
  );
  out.push(
    '| Vendor | Files | kLOC | Detection correct | Parse clean | Crashes | Parser warnings (files) | Parse ms p50 / p95 |',
    '|---|---:|---:|---:|---:|---:|---|---:|'
  );
  for (const v of syntax) {
    out.push(
      `| ${v.vendor} | ${v.files} | ${kloc(v.lines)} | ${pct(v.detectionCorrect, v.files)} | ${pct(v.parseClean, v.files)} | ${
        v.crashes
      } | ${fmtWarnings(v.warningFiles)} | ${ms(v.parseMsP50)} / ${ms(v.parseMsP95)} |`
    );
  }

  out.push('', '### Construct prevalence in device configurations (decision 0013 review trigger)', '');
  out.push(
    '| Vendor | Device files | Banner (#47) | One-line brace block (#46) | deactivate / delete / inactive: (#64) |',
    '|---|---:|---:|---:|---:|'
  );
  for (const v of device) {
    out.push(
      `| ${v.vendor} | ${v.files} | ${v.featureFiles.banner} | ${v.featureFiles.oneLineBrace} | ${v.featureFiles.inactive} |`
    );
  }

  const unsupported = report.files.filter((r) => r.vendor === 'unsupported');
  if (unsupported.length > 0) {
    out.push('', '### Unsupported platforms (detection only)', '');
    out.push('| Source / set | Files | Correctly reported as unsupported | Misdetected as |', '|---|---:|---:|---|');
    const bySet = new Map<string, FileRecord[]>();
    for (const r of unsupported) {
      const key = `${r.source} / ${r.set}`;
      bySet.set(key, [...(bySet.get(key) ?? []), r]);
    }
    for (const [key, list] of bySet) {
      const wrong: Record<string, number> = {};
      for (const r of list) if (!r.detectionCorrect && r.detected) bump(wrong, r.detected);
      out.push(`| ${key} | ${list.length} | ${pct(list.filter((r) => r.detectionCorrect).length, list.length)} | ${fmtWarnings(wrong)} |`);
    }
  }

  const fired = ruleStats.filter((r) => r.findings > 0 && r.applicableFiles >= MIN_FILES_FOR_RATE);
  const ruleRow = (r: RuleSummary): string =>
    `| ${r.id} | ${r.vendor} | ${r.exported ? 'yes' : 'no'} | ${r.level} | ${r.filesFired} / ${r.applicableFiles} (${pct(
      r.filesFired,
      r.applicableFiles
    )}) | ${r.findings} | ${r.findingsPerKloc.toFixed(1)} |`;
  const ruleHeader = [
    '| Rule | Vendor | Shipped | Level | Device files fired | Findings | Findings/kLOC |',
    '|---|---|---|---|---:|---:|---:|',
  ];

  out.push(
    '',
    `### Noisiest rules (top 25 by findings/kLOC; rules with at least ${MIN_FILES_FOR_RATE} applicable device files)`,
    '',
    ...ruleHeader
  );
  for (const r of [...fired].sort((a, b) => b.findingsPerKloc - a.findingsPerKloc).slice(0, 25)) out.push(ruleRow(r));

  const always = ruleStats
    .filter((r) => r.applicableFiles >= MIN_FILES_FOR_RATE && r.filesFired / r.applicableFiles > ALWAYS_FIRES)
    .sort((a, b) => b.filesFired / b.applicableFiles - a.filesFired / a.applicableFiles || a.id.localeCompare(b.id));
  out.push(
    '',
    `### Rules firing on more than ${ALWAYS_FIRES * 100}% of their vendor's device files (likely false positives or posture defaults)`,
    ''
  );
  if (always.length === 0) out.push('None.');
  else out.push(...ruleHeader, ...always.map(ruleRow));

  const review = ruleStats
    .filter(
      (r) =>
        !r.exported && r.applicableFiles >= MIN_FILES_FOR_RATE && r.filesFired / r.applicableFiles > REVIEW_THRESHOLD_0002
    )
    .sort((a, b) => b.filesFired / b.applicableFiles - a.filesFired / a.applicableFiles || a.id.localeCompare(b.id));
  out.push(
    '',
    `### Decision 0002 review list: not-yet-shipped rules firing on more than ${REVIEW_THRESHOLD_0002 * 100}% of their vendor's device files`,
    ''
  );
  if (review.length === 0) out.push('None.');
  else out.push(...ruleHeader, ...review.map(ruleRow));

  const untested = ruleStats.filter((r) => r.applicableFiles < MIN_FILES_FOR_RATE).map((r) => r.id);
  if (untested.length > 0) {
    out.push('', `Rules with fewer than ${MIN_FILES_FOR_RATE} applicable device files (not assessed): ${untested.length}.`);
  }

  const crashing = ruleStats.filter((r) => r.errors > 0);
  out.push('', '### Rule execution errors', '');
  if (crashing.length === 0) out.push('None.');
  else for (const r of crashing) out.push(`- ${r.id}: threw or aborted ${r.errors} time(s)`);

  const crashes = report.files.filter((r) => r.parse?.crashed);
  out.push('', '### Parser crashes', '');
  if (crashes.length === 0) out.push('None.');
  else for (const r of crashes) out.push(`- ${r.source}:${r.path} (${r.vendor}): ${r.parse?.crashed ?? ''}`);

  const misses = report.files.filter((r) => r.kind === 'device' && r.vendor !== 'unsupported' && !r.detectionCorrect);
  out.push('', '### Detection misses on device configurations', '');
  if (misses.length === 0) out.push('None.');
  else
    for (const r of misses.slice(0, 40)) {
      out.push(`- ${r.source}:${r.path}: expected ${r.vendor}, detected ${r.detected ?? 'none'} (${r.confidence})`);
    }
  return `${out.join('\n')}\n`;
}
