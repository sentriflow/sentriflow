import { readFile } from 'node:fs/promises';
import { MAX_CONFIG_SIZE, RuleSet, compareFindings, getVendor, scopeFindings } from '@sentriflow/core';
import type { ConfigDocument, IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import type { CliSuppressor } from './suppressions';
import { detectVendorForFile, scanText } from './scanFile';
import { unsupportedFormatInfo } from './parseWarnings';
import { validateInputFilePath } from './security/pathValidator';

interface ComparisonOptions {
  baseline: string;
  candidate: string;
  vendor: string;
  quiet: boolean;
  explainVendor: boolean;
  allowedBaseDirs: string[] | undefined;
  suppressor: CliSuppressor;
  rulesFor: (vendor: VendorSchema) => Promise<IRule[]>;
}

interface InputStatus {
  file: string;
  status: 'complete' | 'partial' | 'not-analyzed';
  vendor?: string;
  reason?: string;
}

interface LoadedInput {
  file: string;
  path: string;
  text: string;
  vendor: VendorSchema;
}

type Finding = Pick<RuleResult, 'ruleId' | 'level' | 'message' | 'loc'>;

interface ComparisonReport {
  baseline: InputStatus;
  candidate: InputStatus;
  delta: {
    introduced: Finding[];
    resolved: Finding[];
    unchanged: Array<{ baseline: Finding; candidate: Finding }>;
    unmatched: { baseline: Finding[]; candidate: Finding[] };
  } | null;
}

function unavailable(file: string, reason: string, vendor?: string): InputStatus {
  return { file, status: 'not-analyzed', vendor, reason };
}

async function loadInput(file: string, options: ComparisonOptions): Promise<LoadedInput | InputStatus> {
  const validation = validateInputFilePath(file, MAX_CONFIG_SIZE, options.allowedBaseDirs);
  if (!validation.valid || !validation.canonicalPath) {
    return unavailable(file, validation.error ?? 'The file is unavailable.');
  }

  const path = validation.canonicalPath;
  let text: string;
  try {
    text = await readFile(path, 'utf-8');
  } catch {
    return unavailable(file, 'The file could not be read.');
  }

  if (!text.trim()) return unavailable(file, 'The file contains no configuration.');
  if (options.vendor !== 'auto') {
    try {
      return { file, path, text, vendor: getVendor(options.vendor) };
    } catch {
      return unavailable(file, `Unknown vendor: ${options.vendor}`);
    }
  }
  const detected = detectVendorForFile(text, file, options.quiet, options.explainVendor);
  return detected.vendor
    ? { file, path, text, vendor: detected.vendor }
    : unavailable(file, detected.reason);
}

function scanInput(
  input: LoadedInput | InputStatus,
  rules: RuleSet,
  suppressor: CliSuppressor,
  policyPath: string | undefined,
): { status: InputStatus; results: RuleResult[]; document: ConfigDocument | null } {
  if ('status' in input) return { status: input, results: [], document: null };
  const { file, path, text, vendor } = input;
  try {
    const scan = scanText(text, vendor, rules, suppressor, path, undefined, policyPath);
    const unsupported = unsupportedFormatInfo(scan.warnings);
    if (unsupported) {
      return { status: unavailable(file, unsupported.skipped.reason, vendor.id), results: [], document: null };
    }
    if (scan.warnings.length > 0) {
      return {
        status: { file, vendor: vendor.id, status: 'partial', reason: 'The parser reported warnings. See scan diagnostics.' },
        results: [],
        document: null,
      };
    }
    if (!scan.document?.firstStatement()) {
      return { status: unavailable(file, 'The file contains no parsed configuration statements.', vendor.id), results: [], document: null };
    }
    return { status: { file, vendor: vendor.id, status: 'complete' }, results: scan.results, document: scan.document };
  } catch {
    return { status: unavailable(file, 'The scan could not be completed.', vendor.id), results: [], document: null };
  }
}

function view(result: RuleResult): Finding {
  return { ruleId: result.ruleId, level: result.level, message: result.message, loc: result.loc };
}

/** Compare two complete snapshots. Paths identify inputs; object identities remain in-process. */
export async function compareScans(options: ComparisonOptions): Promise<{
  report: ComparisonReport;
  candidateFailures: RuleResult[];
  selectedRules: IRule[];
}> {
  const baseline = await loadInput(options.baseline, options);
  const candidate = await loadInput(options.candidate, options);
  const baselineVendor = 'path' in baseline ? baseline.vendor : undefined;
  const candidateVendor = 'path' in candidate ? candidate.vendor : undefined;
  if (baselineVendor && candidateVendor && baselineVendor.id !== candidateVendor.id) {
    const reason = 'The inputs selected different vendors. Specify the vendor if both are exports from the same platform.';
    return { report: {
      baseline: unavailable(baseline.file, reason, baselineVendor.id),
      candidate: unavailable(candidate.file, reason, candidateVendor.id),
      delta: null,
    }, candidateFailures: [], selectedRules: [] };
  }
  const vendor = candidateVendor ?? baselineVendor;
  const selectedRules = vendor ? await options.rulesFor(vendor) : [];
  const rules = new RuleSet(selectedRules);
  // Both exports represent the same logical device. File-based suppressions
  // apply to the candidate path on both sides; inline directives stay local.
  const policyPath = 'path' in candidate ? candidate.path : options.candidate;
  const before = scanInput(baseline, rules, options.suppressor, policyPath);
  const after = scanInput(candidate, rules, options.suppressor, policyPath);
  const report: ComparisonReport = { baseline: before.status, candidate: after.status, delta: null };
  if (before.status.status !== 'complete' || after.status.status !== 'complete' || !before.document || !after.document) {
    return { report, candidateFailures: [], selectedRules };
  }

  const left = scopeFindings(before.document, before.results, 'config');
  const right = scopeFindings(after.document, after.results, 'config');
  const delta = compareFindings(left.scoped, right.scoped);
  const introduced = delta.introduced.map((i) => right.findings[i]!);
  report.delta = {
    introduced: introduced.map(view),
    resolved: delta.resolved.map((i) => view(left.findings[i]!)),
    unchanged: delta.unchanged.map(({ baseline, candidate }) => ({
      baseline: view(left.findings[baseline]!),
      candidate: view(right.findings[candidate]!),
    })),
    unmatched: { baseline: left.unmatched.map(view), candidate: right.unmatched.map(view) },
  };
  return { report, candidateFailures: [...introduced, ...right.unmatched], selectedRules };
}

export function formatComparison(report: ComparisonReport): string {
  const labels = { complete: 'Complete', partial: 'Partial', 'not-analyzed': 'Not analyzed' };
  const input = (label: string, status: InputStatus) =>
    `${label}: ${status.file} (${labels[status.status]}${status.vendor ? `, ${status.vendor}` : ''})` +
    (status.reason ? `\n  ${status.reason}` : '');
  const lines = [input('Baseline', report.baseline), input('Candidate', report.candidate)];
  const { delta } = report;
  if (!delta) return [...lines, 'Comparison unavailable.'].join('\n');
  for (const [label, findings] of [
    ['Introduced', delta.introduced],
    ['Resolved', delta.resolved],
    ['Unmatched baseline', delta.unmatched.baseline],
    ['Unmatched candidate', delta.unmatched.candidate],
  ] as const) {
    lines.push(`${label}: ${findings.length}`);
    for (const finding of findings) {
      const at = finding.loc ? `line ${finding.loc.startLine + 1}` : 'no line';
      lines.push(`  ${at}  ${finding.level}  ${finding.ruleId}  ${finding.message}`);
    }
  }
  lines.push(`Unchanged: ${delta.unchanged.length}`);
  return lines.join('\n');
}
