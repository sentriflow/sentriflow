/**
 * Vendor detection and parser-warning notices
 *
 * Decides which vendor a document is scanned with and builds the diagnostics
 * that tell the user when detection failed or the parser had to guess. Free
 * of the vscode API so it can be unit tested.
 */

import { detectVendorWithConfidence, getVendor, isPartialScanWarning, isValidVendor } from '@sentriflow/core';
import type { DetectionConfidence, ParseWarning, VendorDetectionExplanation, VendorSchema } from '@sentriflow/core';

/** Diagnostic source for vendor-detection notices. */
export const VENDOR_NOTICE_SOURCE = 'sentriflow-vendor';
/** Diagnostic source for parser warnings. */
export const PARSER_NOTICE_SOURCE = 'sentriflow-parser';
/** Diagnostic code of the "vendor could not be detected" notice. */
export const VENDOR_UNDETECTED_CODE = 'vendor-undetected';
/** Diagnostic code of the "vendor detected with low confidence" notice. */
export const VENDOR_LOW_CONFIDENCE_CODE = 'vendor-low-confidence';
export const UNSUPPORTED_FORMAT_CODE = 'UNSUPPORTED_FORMAT';
export const NO_CONFIGURATION_STATEMENTS_CODE = 'NO_CONFIGURATION_STATEMENTS';

export const noStatementsNotice: ScanNotice = {
  line: 0,
  message: 'No configuration statements were parsed.',
  source: PARSER_NOTICE_SOURCE,
  code: NO_CONFIGURATION_STATEMENTS_CODE,
};
export const AUTOMATIC_SIZE_LIMIT_CODE = 'automatic-size-limit';

export function unsupportedDetection(reason: string): boolean {
  return reason.endsWith('which is not yet supported') || reason.startsWith('XML configuration not recognised');
}

export function unsupportedFormatWarning(warnings: readonly ParseWarning[]): ParseWarning | undefined {
  return warnings.find((warning) => warning.code === UNSUPPORTED_FORMAT_CODE);
}

/** Both scan warnings and their cached editor diagnostics carry this code. */
export function isPartialScanNotice(item: { readonly code?: unknown }): boolean {
  return typeof item.code === 'string' && isPartialScanWarning(item.code);
}

export function hasPartialScan(items: readonly { readonly code?: unknown }[]): boolean {
  return items.some(isPartialScanNotice);
}

/** Did parsing lose scope independently of Junos group inheritance? */
export function hasParserRecovery(items: readonly { readonly code?: unknown }[]): boolean {
  return items.some((item) => item.code !== 'JUNOS_INHERITANCE_UNRESOLVED' && isPartialScanNotice(item));
}

/** At most this many lines are marked per parser warning. */
export const MAX_WARNING_LINES = 20;

/** How the vendor for a scan was decided. */
export type VendorResolution =
  | {
      kind: 'vendor';
      /** Value to pass to the parser: a schema, or 'auto' to let it detect. */
      option: VendorSchema | 'auto';
      /** 'explicit' = per-document override or the global setting. */
      confidence: DetectionConfidence | 'explicit';
      reason: string;
    }
  | { kind: 'undetected'; reason: string }
  | { kind: 'unsupported'; reason: string };

export interface VendorResolutionInput {
  /** Per-document override (vendor ID), if any. */
  override?: string | undefined;
  /** Global `sentriflow.defaultVendor` setting ('auto' or a vendor ID). */
  setting: string;
  /** Document text. */
  text: string;
}

interface ExplicitVendorResolution {
  kind: 'vendor';
  option: VendorSchema;
  confidence: 'explicit';
  source: 'file' | 'setting';
  reason: string;
}

/** Read explicit choices in the same order for scans and their explanation. */
export function resolveExplicitVendor(
  override: string | undefined,
  setting: string
): ExplicitVendorResolution | undefined {
  if (override && isValidVendor(override)) {
    return {
      kind: 'vendor',
      option: getVendor(override),
      confidence: 'explicit',
      source: 'file',
      reason: `Vendor chosen for this file: ${override}`,
    };
  }
  if (!override && setting !== 'auto' && isValidVendor(setting)) {
    return {
      kind: 'vendor',
      option: getVendor(setting),
      confidence: 'explicit',
      source: 'setting',
      reason: `Vendor set in settings: ${setting}`,
    };
  }

  return undefined;
}

/**
 * Decide the vendor for a scan. An explicit choice (per-document override,
 * then the global setting) always wins; otherwise the vendor is auto-detected
 * and an undetectable document is reported instead of being scanned as Cisco IOS.
 */
export function resolveVendorForScan(input: VendorResolutionInput): VendorResolution {
  const { override, setting, text } = input;

  const explicit = resolveExplicitVendor(override, setting);
  if (explicit) return explicit;

  const detection = detectVendorWithConfidence(text);
  if (!detection.vendor) {
    return { kind: unsupportedDetection(detection.reason) ? 'unsupported' : 'undetected', reason: detection.reason };
  }
  return {
    kind: 'vendor',
    option: 'auto',
    confidence: detection.confidence,
    reason: detection.reason,
  };
}

/** Format evidence from the current document separately from a previous scan's choice. */
export function formatVendorDetectionExplanation(
  explanation: VendorDetectionExplanation,
  cachedVendor: VendorSchema | undefined
): string[] {
  const { selection, confidence, runnerUp, margin, matches } = explanation;
  const lines: string[] = [];
  if (cachedVendor && cachedVendor.id !== selection.vendor?.id) {
    lines.push(`Cached scan vendor is ${cachedVendor.name}.`);
  }

  if (selection.vendor) {
    lines.push(`Fresh automatic detection selected ${selection.vendor.name}.`);
    lines.push(`Advisory confidence is ${confidence}.`);
    if (selection.confidence !== confidence) {
      lines.push(`Automatic scan confidence is ${selection.confidence}.`);
    }
  } else {
    lines.push('Fresh automatic detection did not identify a vendor.');
  }
  lines.push(selection.reason);

  if (runnerUp?.vendorId && margin !== null) {
    const unit = margin === 1 ? 'rank' : 'ranks';
    lines.push(`Closest alternative is ${getVendor(runnerUp.vendorId).name} (${margin} ${unit} apart).`);
  }

  if (matches.length) lines.push('Fresh evidence');
  for (const match of matches) {
    const label = match.lines.length === 1 ? 'line' : 'lines';
    const locations = match.lines.map((line) => line + 1).join(', ');
    lines.push(locations ? `  ${match.note} (${label} ${locations})` : `  ${match.note}`);
  }
  return lines;
}

/** A diagnostic to show, independent of the vscode API (severity is always Information). */
export interface ScanNotice {
  /** Zero-based line. */
  line: number;
  message: string;
  source: string;
  code: string;
}

/**
 * Notice for a vendor resolution: an undetectable vendor, or a low-confidence
 * guess. Null when there is nothing to tell the user.
 */
export function vendorNotice(resolution: VendorResolution): ScanNotice | null {
  if (resolution.kind === 'unsupported') {
    return { line: 0, message: resolution.reason, source: VENDOR_NOTICE_SOURCE, code: UNSUPPORTED_FORMAT_CODE };
  }
  if (resolution.kind === 'undetected') {
    return {
      line: 0,
      message: `SentriFlow couldn't detect the vendor (${resolution.reason}) — choose one`,
      source: VENDOR_NOTICE_SOURCE,
      code: VENDOR_UNDETECTED_CODE,
    };
  }
  if (resolution.confidence === 'low') {
    return {
      line: 0,
      message: `SentriFlow guessed the vendor (${resolution.reason}) — choose one if this is wrong`,
      source: VENDOR_NOTICE_SOURCE,
      code: VENDOR_LOW_CONFIDENCE_CODE,
    };
  }
  return null;
}

/**
 * Notices for parser warnings, one per affected line (capped per warning).
 * Warning lines are zero-based like ConfigNode.loc; lines outside the document
 * are dropped and a warning without usable lines is shown at line 1.
 */
export function parseWarningNotices(
  warnings: readonly ParseWarning[],
  lineCount: number
): ScanNotice[] {
  const notices: ScanNotice[] = [];
  const lastLine = Math.max(0, lineCount - 1);

  for (const warning of warnings) {
    const lines = [...new Set(warning.lines.filter((l) => Number.isInteger(l) && l >= 0 && l <= lastLine))];
    lines.sort((a, b) => a - b);
    if (lines.length === 0) lines.push(0);

    const shown = lines.slice(0, MAX_WARNING_LINES);
    const hidden = lines.length - shown.length;
    shown.forEach((line, i) => {
      const more = hidden > 0 && i === shown.length - 1 ? ` (+${hidden} more line${hidden === 1 ? '' : 's'})` : '';
      notices.push({
        line,
        message: `${warning.message}${more}`,
        source: PARSER_NOTICE_SOURCE,
        code: warning.code,
      });
    });
  }
  return notices;
}

// ----------------------------------------------------------------------------
// Documents whose vendor could not be detected (URI -> reason), for the status bar
// ----------------------------------------------------------------------------

const undetectedDocuments = new Map<string, string>();

export function markVendorUndetected(uri: string, reason: string): void {
  undetectedDocuments.set(uri, reason);
}

export function clearVendorUndetected(uri: string): void {
  undetectedDocuments.delete(uri);
}

/** The reason detection failed for this document, or undefined if it did not. */
export function getVendorUndetectedReason(uri: string): string | undefined {
  return undetectedDocuments.get(uri);
}
