// packages/cli/src/scanFile.ts
//
// The per-file scan of directory and multi-file scans: read, detect the
// vendor, scan() (parse, run rules, apply suppressions), extract the IP
// summary. scanText is the scan() call of every CLI path.
// The serial loop and the parallel scan workers both call
// scanOneFile, so a file produces the same result and the same stderr lines
// whichever runs it. Messages go to console.error; a worker captures them and
// the main thread replays them in input order.

import { readFile } from 'fs/promises';
import { isUtf8 } from 'node:buffer';
import { statSync } from 'fs';
import { basename } from 'path';
import {
  MAX_CONFIG_SIZE,
  detectVendorWithConfidence,
  explainVendorDetection,
  getVendor,
  getAvailableVendors,
  extractIPSummary,
  extractConsistency,
  filterIPSummary,
  scan,
} from '@sentriflow/core';
import type {
  RuleEngine, RuleResult, RuleSource, ScanResult, VendorSchema, VendorDetectionExplanation,
} from '@sentriflow/core';
import { maskedLinesOf, type FileResults } from './sarif';
import type { CliSuppressor } from './suppressions';
import { formatParseWarnings, partialScanInfo, unsupportedFormatInfo } from './parseWarnings';
import { validateInputFilePath } from './security/pathValidator';

function formatVendorExplanation(label: string, { selection, matches, runnerUp }: VendorDetectionExplanation): string {
  const vendor = selection.vendor;
  const selected = vendor ? `${vendor.name} (${vendor.id})` : selection.reason;
  const lines = [`Vendor detection for ${label}: ${selected}`];
  if (runnerUp?.vendorId) {
    const runner = getVendor(runnerUp.vendorId);
    lines.push(`  Advisory runner-up: ${runner.name} (${runner.id})`);
  }
  for (const { note, markerId, lines: sourceLines } of matches) {
    const numbers = sourceLines.map((line) => line + 1).join(', ');
    const location = numbers ? ` [${sourceLines.length === 1 ? 'line' : 'lines'} ${numbers}]` : '';
    lines.push(`  ${note} (${markerId})${location}`);
  }
  return lines.join('\n');
}

/**
 * Auto-detect the vendor for a file. Never falls back silently to Cisco IOS:
 * when nothing matches, warns on stderr (naming the file) and returns a null
 * vendor; the caller counts the file as skipped (the run then exits with code 2).
 */
export function detectVendorForFile(
  content: string,
  label: string,
  quiet: boolean,
  explainVendor = false,
): { vendor: VendorSchema | null; reason: string; lowConfidence: boolean } {
  const explanation = explainVendor ? explainVendorDetection(content) : undefined;
  const detection = explanation?.selection ?? detectVendorWithConfidence(content);
  if (!detection.vendor) {
    console.error(
      `Warning: could not auto-detect vendor for ${label} (${detection.reason}). ` +
        `Skipping file; re-run with -v <vendor> (${getAvailableVendors().join(', ')}).`
    );
  } else if (detection.confidence === 'low' && !quiet) {
    console.error(
      `Warning: low-confidence vendor detection for ${label}: ${detection.vendor.name} ` +
        `(${detection.reason}). Use -v <vendor> to set it explicitly.`
    );
  }
  if (explanation) console.error(formatVendorExplanation(label, explanation));
  return { vendor: detection.vendor, reason: detection.reason, lowConfidence: detection.confidence === 'low' };
}

function hasConflictingVendor(content: string, vendorId: string): boolean {
  const detected = detectVendorWithConfidence(content);
  return !!detected.vendor && detected.confidence !== 'low' && detected.vendor.id !== vendorId;
}

/** Filters an IP summary down to the addresses kept by --filter-special-ips. */
export function filterSpecialIpSummary(
  summary: ReturnType<typeof extractIPSummary>
): ReturnType<typeof extractIPSummary> {
  return filterIPSummary(summary, {
    keepPublic: true,
    keepPrivate: true,
    keepCgnat: true,
    keepLoopback: false,
    keepLinkLocal: false,
    keepMulticast: false,
    keepReserved: false,
    keepUnspecified: false,
    keepBroadcast: false,
    keepDocumentation: false,
  });
}

export interface SkippedRuleScan {
  skipped: NonNullable<FileResults['skipped']>;
  warnings?: FileResults['warnings'];
}

/**
 * Scans one text with the run's rules and suppressions (see scan()), prints
 * its parse warnings and inline-directive warnings on stderr, labelled with
 * the file (or `<stdin>`), and counts what was suppressed.
 */
export function scanText(
  content: string,
  vendor: VendorSchema,
  rules: RuleSource,
  suppressor: CliSuppressor,
  filePath?: string,
  engine?: RuleEngine,
  suppressionPath = filePath
): ScanResult & { skippedScan?: SkippedRuleScan } {
  const result = scan(content, {
    vendor,
    rules,
    engine,
    suppressions: suppressor.scanOptions(suppressionPath),
  });
  for (const warning of formatParseWarnings(result.warnings, filePath ?? '<stdin>')) {
    console.error(warning);
  }
  suppressor.warnDirectives(result.directiveWarnings, filePath);
  const unsupported = unsupportedFormatInfo(result.warnings);
  if (unsupported) return { ...result, skippedScan: unsupported };
  // A Junos scan with unresolved inheritance retains its partial outcome.
  if (result.document && !result.document.firstStatement() && !partialScanInfo(result.warnings)) {
    const reason = 'No configuration statements were parsed.';
    console.error(`Warning: ${filePath ?? '<stdin>'}: ${reason}`);
    return { ...result, skippedScan: { skipped: { code: 'NO_STATEMENTS', reason } } };
  }
  suppressor.count(result.suppressed);
  return result;
}

/** Settings of a directory or multi-file scan that every file shares (plain data). */
export interface ScanSettings {
  /**
   * 'directory': inputs are canonical paths found by the directory scanner.
   * 'files': inputs are command-line arguments, validated here.
   */
  mode: 'directory' | 'files';
  /** -v/--vendor value ('auto' or a vendor id). */
  vendor: string;
  quiet: boolean;
  explainVendor?: boolean;
  filterSpecialIps: boolean;
  /** Check result types before quiet mode or worker transfer filters them. */
  checkPassedValues?: boolean;
  consistency?: boolean;
  /** Cross-check an explicit vendor selection before extracting hierarchy evidence. */
  verifyConsistencyVendor?: boolean;
  /** SEC-011: allowed base directories (undefined with --allow-external). */
  allowedBaseDirs?: string[];
  /**
   * Which results' lines the scan masks for SARIF fingerprints
   * (`FileResults.maskedLines`): those of failed and suppressed findings, or
   * of passed results too; none when unset (other output formats).
   */
  maskedLines?: 'failed' | 'all';
}

/** What scanning one file produced. */
export interface FileScanOutcome {
  fileResult: FileResults;
  /** True when the vendor could not be auto-detected (the run exits 2). */
  undetected: boolean;
  /** Passed results removed from `fileResult.results` (see {@link omitPassedResults}). */
  passedOmitted?: number;
}

export function hasInvalidPassedValue(
  results: readonly RuleResult[],
  suppressed?: FileResults['suppressed'],
): boolean {
  return results.some(({ passed }) => typeof passed !== 'boolean') ||
    (suppressed?.some(({ result }) => typeof result.passed !== 'boolean') ?? false);
}

/**
 * Removes passed results from an outcome, keeping their count, for output
 * formats that only show failures (a scan worker's transfer optimisation).
 */
export function omitPassedResults(outcome: FileScanOutcome): FileScanOutcome {
  const results = outcome.fileResult.results;
  const failed = results.filter((r) => !r.passed);
  if (failed.length === results.length) return outcome;
  return {
    ...outcome,
    fileResult: { ...outcome.fileResult, results: failed },
    passedOmitted: (outcome.passedOmitted ?? 0) + results.length - failed.length,
  };
}

/** Records a failed scan without putting exception details into the report. */
function failedFile(filePath: string, code: 'INPUT_UNAVAILABLE' | 'SCAN_FAILED', reason: string): FileScanOutcome {
  return { fileResult: { filePath, results: [], skipped: { code, reason } }, undetected: false };
}

/** Scans one file and records read or analysis errors as skipped inputs. */
export async function scanOneFile(
  input: string,
  settings: ScanSettings,
  rules: RuleSource,
  engine: RuleEngine,
  suppressor: CliSuppressor
): Promise<FileScanOutcome> {
  let filePath = input;
  if (settings.mode === 'files') {
    // Validate file path
    const fileValidation = validateInputFilePath(input, MAX_CONFIG_SIZE, settings.allowedBaseDirs);
    if (!fileValidation.valid) {
      // FR-016: Continue processing remaining files on error
      console.error(`Error processing ${input}: ${fileValidation.error}`);
      return failedFile(input, 'INPUT_UNAVAILABLE', 'The file could not be read. See stderr for details.');
    }
    filePath = fileValidation.canonicalPath!;
  }

  try {
    if (settings.mode === 'files') {
      const stats = statSync(filePath);
      if (stats.size > MAX_CONFIG_SIZE) {
        console.error(`Error: ${input} exceeds maximum size`);
        return failedFile(input, 'INPUT_UNAVAILABLE', 'The file exceeds the maximum size.');
      }
    }

    // Keep the rule scan's normal UTF-8 decoding even if an invalid capture
    // can't be used to establish a peer majority.
    const capture = settings.consistency ? await readFile(filePath) : await readFile(filePath, 'utf-8');
    const content = typeof capture === 'string' ? capture : capture.toString('utf8');

    // Resolve vendor per file
    let vendor: VendorSchema | null;
    let skipReason = '';
    let lowConfidence = false;
    if (settings.vendor === 'auto') {
      const detected = detectVendorForFile(content, filePath, settings.quiet, settings.explainVendor);
      vendor = detected.vendor;
      skipReason = detected.reason;
      lowConfidence = detected.lowConfidence;
    } else {
      vendor = getVendor(settings.vendor);
    }
    if (!vendor) {
      return {
        fileResult: { filePath, results: [], skipped: { reason: skipReason } },
        undetected: true,
      };
    }

    // The rule source gives one rule list per vendor, so the engine indexes each vendor once
    const { results: kept, suppressed, document, warnings, skippedScan } = scanText(content, vendor, rules, suppressor, filePath, engine);
    const platform = { id: vendor.id, name: vendor.name };
    if (skippedScan) {
      return { fileResult: { filePath, results: [], vendor: platform, ...skippedScan }, undetected: false };
    }
    const partial = partialScanInfo(warnings);
    const consistency: Pick<FileResults, 'consistencyProfile' | 'consistencyExclusion'> = {};
    if (settings.consistency && document && !partial) {
      if (typeof capture !== 'string' && (!isUtf8(capture) || capture.includes(0))) {
        consistency.consistencyExclusion = 'capture is not valid UTF-8 configuration text';
      } else if (lowConfidence) {
        consistency.consistencyExclusion = 'low vendor confidence';
      } else if (settings.verifyConsistencyVendor && settings.vendor !== 'auto' && hasConflictingVendor(content, vendor.id)) {
        consistency.consistencyExclusion = 'detected capture platform conflicts with the selected vendor';
      } else {
        // An advisory extraction failure must never discard the ordinary scan results.
        try {
          consistency.consistencyProfile = extractConsistency(document, vendor.id);
        } catch {
          consistency.consistencyExclusion = 'could not extract settings';
        }
      }
    }
    const invalidPassedValue = settings.checkPassedValues ? hasInvalidPassedValue(kept, suppressed) : undefined;
    let results = kept;

    // Filter to failures only if quiet mode
    if (settings.quiet) {
      results = results.filter((r) => !r.passed);
    }

    // Extract IP summary for this file (include subnet network addresses)
    let fileIpSummary = extractIPSummary(content, { includeSubnetNetworks: true });

    // Apply IP filtering if enabled (via CLI option or config)
    if (settings.filterSpecialIps) {
      fileIpSummary = filterSpecialIpSummary(fileIpSummary);
    }

    return {
      fileResult: {
        filePath,
        results,
        vendor: platform,
        ipSummary: fileIpSummary,
        ...partial,
        ...consistency,
        suppressed,
        ...(invalidPassedValue !== undefined && { invalidPassedValue }),
        // masked where the document is (this thread or a worker), so the text never leaves it
        ...(settings.maskedLines && {
          maskedLines: maskedLinesOf(document, results, suppressed, settings.maskedLines === 'all'),
        }),
      },
      undetected: false,
    };
  } catch (err) {
    // Report per-file errors but continue scanning
    const errMsg = err instanceof Error ? err.message : 'Unknown error';
    if (settings.mode === 'directory') {
      console.error(`  Error processing ${basename(filePath)}: ${errMsg}`);
    } else {
      console.error(`Error processing ${basename(input)}: ${errMsg}`);
    }
    // FR-016: Continue processing remaining files.
    return failedFile(input, 'SCAN_FAILED', 'The file could not be read or analyzed. See stderr for details.');
  }
}

/** Totals of a directory or multi-file scan, accumulated in input order. */
export interface ScanTotals {
  fileResults: FileResults[];
  failures: number;
  passed: number;
  suppressed: number;
  undetected: number;
}

export function createScanTotals(): ScanTotals {
  return { fileResults: [], failures: 0, passed: 0, suppressed: 0, undetected: 0 };
}

/** Adds one file's outcome to the totals. */
export function recordOutcome(totals: ScanTotals, outcome: FileScanOutcome): void {
  const fr = outcome.fileResult;
  totals.fileResults.push(fr);
  totals.failures += countWhere(fr.results, (r) => !r.passed);
  totals.passed += countWhere(fr.results, (r) => r.passed) + (outcome.passedOmitted ?? 0);
  totals.suppressed += fr.suppressed?.length ?? 0;
  if (outcome.undetected) totals.undetected++;
}

function countWhere(results: readonly RuleResult[], pred: (r: RuleResult) => boolean): number {
  let n = 0;
  for (const r of results) if (pred(r)) n++;
  return n;
}
