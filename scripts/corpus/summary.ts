/**
 * Compact, committed summary of a corpus run for the website (gecko#60).
 * Device files of supported vendors only; no third-party content.
 */

import {
  MIN_FILES_FOR_RATE,
  summarizeRulesByVendor,
  summarizeVendors,
  type CorpusReport,
  type RuleVendorCounts,
} from './analyze';

export interface CorpusSummary {
  schemaVersion: 1;
  run: { date: string; engineCommit: string };
  /** Supported vendors' device files; sources with status ok. */
  totals: { deviceFiles: number; sources: number };
  /** Rule rates are only meaningful at or above this many applicable files. */
  minFilesForRate: number;
  vendors: Record<
    string,
    { deviceFiles: number; sources: number; detectionCorrect: number; parseClean: number }
  >;
  /** Rule id -> vendor -> device-file counts. */
  rules: Record<string, Record<string, RuleVendorCounts>>;
}

export function buildSummary(report: CorpusReport): CorpusSummary {
  const vendors: CorpusSummary['vendors'] = {};
  let deviceFiles = 0;
  for (const v of summarizeVendors(report.files, report.rules)) {
    if (v.kind !== 'device') continue;
    vendors[v.vendor] = {
      deviceFiles: v.files,
      sources: v.sources,
      detectionCorrect: v.detectionCorrect,
      parseClean: v.parseClean,
    };
    deviceFiles += v.files;
  }
  return {
    schemaVersion: 1,
    run: { date: report.generatedAt.slice(0, 10), engineCommit: report.engineCommit },
    totals: { deviceFiles, sources: report.sources.filter((s) => s.status === 'ok').length },
    minFilesForRate: MIN_FILES_FOR_RATE,
    vendors,
    rules: summarizeRulesByVendor(report.files, report.rules, report.ruleSets),
  };
}
