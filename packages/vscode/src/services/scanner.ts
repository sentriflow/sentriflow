/**
 * Scanner Service
 *
 * Core scanning logic for document validation: core's scan() with the
 * incremental parser, then diagnostics generation.
 */

import * as vscode from 'vscode';
import { detectVendorWithConfidence, scan } from '@sentriflow/core';
import type { VendorSchema } from '@sentriflow/core';
import { getState } from '../state/context';
import { diagnosticCode } from './diagnosticCode';

/** Diagnostic code for a rule id, linked to its docs page when it has one. */
export function linkedDiagnosticCode(ruleId: string): string | { value: string; target: vscode.Uri } {
  const code = diagnosticCode(ruleId);
  return typeof code === 'string'
    ? code
    : { value: code.value, target: vscode.Uri.parse(code.target) };
}
import {
  SUPPORTED_LANGUAGES,
  MAX_FILE_SIZE,
  formatCategory,
} from '../utils/helpers';
import { ruleSource } from './ruleManager';
import {
  AUTOMATIC_SIZE_LIMIT_CODE,
  clearVendorUndetected,
  hasParserRecovery,
  hasPartialScan,
  markVendorUndetected,
  noStatementsNotice,
  parseWarningNotices,
  resolveVendorForScan,
  PARSER_NOTICE_SOURCE,
  unsupportedFormatWarning,
  vendorNotice,
} from './vendorDetection';
import type { ScanNotice } from './vendorDetection';
import type { ScanOutcome } from './scanFeedback';
import { updateStatusBar, updateStatusForDiagnostics, updateVendorStatusBar } from '../ui/statusBar';

// ============================================================================
// Severity Mapping
// ============================================================================

/**
 * Map rule severity level to VS Code diagnostic severity.
 */
export function mapSeverity(level: string): vscode.DiagnosticSeverity {
  switch (level) {
    case 'error':
      return vscode.DiagnosticSeverity.Error;
    case 'warning':
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

/**
 * Convert a notice to an Information diagnostic at its line.
 */
export function noticeToDiagnostic(
  document: vscode.TextDocument,
  notice: ScanNotice
): vscode.Diagnostic | null {
  if (notice.line < 0 || notice.line >= document.lineCount) {
    return null;
  }
  const diagnostic = new vscode.Diagnostic(
    document.lineAt(notice.line).range,
    notice.message,
    vscode.DiagnosticSeverity.Information
  );
  diagnostic.source = notice.source;
  diagnostic.code = notice.code;
  return diagnostic;
}

// ============================================================================
// Scan Scheduling
// ============================================================================

/**
 * Schedule a document scan with debouncing.
 * Multiple rapid changes will be coalesced into a single scan.
 */
export function scheduleScan(document: vscode.TextDocument, delay: number): void {
  const state = getState();

  // Skip non-file schemes (git, gitlens, untitled, etc.)
  if (document.uri.scheme !== 'file') {
    return;
  }

  // Skip unsupported languages
  if (!SUPPORTED_LANGUAGES.includes(document.languageId)) {
    return;
  }

  const uri = document.uri.toString();

  // Clear existing timer for this document
  const existingTimer = state.debounceTimers.get(uri);
  if (existingTimer) {
    clearTimeout(existingTimer);
  }

  // Schedule new scan
  const timer = setTimeout(() => {
    state.debounceTimers.delete(uri);
    runScan(document, false);
  }, delay);

  state.debounceTimers.set(uri, timer);
}

// ============================================================================
// Core Scanning
// ============================================================================

/**
 * Run a scan on a document.
 * This is the main entry point for document validation.
 *
 * Returns what happened and never tells the user: the scan commands turn the
 * outcome into a notification; scans on open, edit and save ignore it.
 * `findings` counts the rule diagnostics set for the document after
 * suppression, every severity, not the vendor and parser notices.
 */
export function runScan(document: vscode.TextDocument, force: boolean): ScanOutcome {
  const state = getState();

  // Skip non-file schemes (git, gitlens, untitled, etc.)
  if (document.uri.scheme !== 'file') {
    return document.uri.scheme === 'untitled' ? { kind: 'unsaved' } : { kind: 'notFile' };
  }

  const uri = document.uri.toString();

  // Skip unsupported languages unless forced
  if (!force && !SUPPORTED_LANGUAGES.includes(document.languageId)) {
    return { kind: 'skipped' };
  }

  // Increment scan version to invalidate in-flight scans
  const currentVersion = (state.scanVersions.get(uri) ?? 0) + 1;
  state.scanVersions.set(uri, currentVersion);

  // A delayed scan may run after the user switches tabs. Always publish
  // diagnostics for that file, but keep the active editor's status and vendor.
  const active = vscode.window.activeTextEditor;
  const showStatus = !active || active.document.uri.toString() === uri;
  try {
    const text = document.getText();
    const override = state.documentVendorOverrides.get(uri);
    // The XML language covers many non-device files. Only scan a recognizable
    // PAN-OS export automatically unless the user chose a vendor for this file.
    if (!force && document.languageId === 'xml' && (!override || override === 'auto') &&
        detectVendorWithConfidence(text).vendor?.id !== 'paloalto-panos') {
      if (state.incrementalParser.getCachedVendor(uri)) {
        state.incrementalParser.invalidate(uri);
        state.diagnosticCollection.delete(document.uri);
        if (showStatus) updateStatusForDiagnostics(undefined);
      }
      return { kind: 'skipped' };
    }
    if (showStatus) {
      state.statusBarItem.text = '$(sync~spin) SentriFlow';
      state.statusBarItem.backgroundColor = undefined;
      state.statusBarItem.tooltip = 'Scanning configuration...';
    }
    if (!force && text.length > MAX_FILE_SIZE) {
      const diagnostic = noticeToDiagnostic(document, {
        line: 0,
        source: PARSER_NOTICE_SOURCE,
        code: AUTOMATIC_SIZE_LIMIT_CODE,
        message: 'This file exceeds the automatic scan limit. Run Scan Configuration to check it explicitly.',
      });
      state.diagnosticCollection.set(document.uri, diagnostic ? [diagnostic] : []);
      if (showStatus) updateStatusBar('notAnalyzed');
      return { kind: 'skipped' };
    }

    // Quick exit for empty documents
    if (text.trim().length === 0) {
      state.diagnosticCollection.delete(document.uri);
      if (showStatus) updateStatusBar('notAnalyzed');
      return { kind: 'empty' };
    }

    // Per-document override first, then the global setting, then detection
    const config = vscode.workspace.getConfiguration('sentriflow');
    const vendorSetting = config.get<string>('defaultVendor', 'auto');
    const resolution = resolveVendorForScan({ override, setting: vendorSetting, text });

    if (state.debugMode && override) {
      state.outputChannel.appendLine(`[DEBUG] Using per-document vendor override: ${override}`);
    }

    // Vendor could not be detected: do not guess Cisco IOS. Show one hint and
    // let the user choose a vendor.
    if (resolution.kind !== 'vendor') {
      state.incrementalParser.invalidate(uri);
      markVendorUndetected(uri, resolution.reason);
      const hint = vendorNotice(resolution);
      const hintDiagnostic = hint ? noticeToDiagnostic(document, hint) : null;
      state.diagnosticCollection.set(document.uri, hintDiagnostic ? [hintDiagnostic] : []);
      if (showStatus) {
        if (resolution.kind === 'unsupported') updateStatusBar('notAnalyzed');
        else updateStatusBarUndetected(state, resolution.reason);
        updateVendorStatusBar();
      }
      if (state.debugMode) {
        state.outputChannel.appendLine(
          `[DEBUG] Vendor not detected for ${document.fileName}: ${resolution.reason}`
        );
      }
      return resolution;
    }
    clearVendorUndetected(uri);
    const vendorOption: VendorSchema | 'auto' = resolution.option;

    // Detect (unless chosen), parse with the incremental parser, run the
    // rules and drop findings suppressed by inline sentriflow-disable
    // comments or .sentriflow-suppressions.json. With 'auto', the vendor the
    // parser keeps for this document stays in use, as the parser would choose.
    const { results, warnings, document: parsed } = scan(text, {
      vendor: vendorOption === 'auto' ? (state.incrementalParser.getCachedVendor(uri) ?? 'auto') : vendorOption,
      rules: ruleSource(),
      engine: state.engine,
      parse: (t, vendor) => state.incrementalParser.parseDocument(uri, t, document.version, vendor),
      suppressions: state.suppressionManager.scanOptions(document.uri),
    });

    // Get the vendor that was actually used
    const usedVendor = state.incrementalParser.getCachedVendor(uri);
    if (showStatus && usedVendor) {
      state.currentVendor = usedVendor;
    }

    // Log incremental parsing stats in debug mode
    if (state.debugMode) {
      const parseStats = state.incrementalParser.getLastStats();
      if (parseStats) {
        if (!parseStats.fullParse) {
          state.outputChannel.appendLine(
            `[DEBUG] Incremental parse: ${parseStats.sectionsReparsed} sections reparsed in ${parseStats.parseTimeMs.toFixed(2)}ms (${parseStats.vendorId})`
          );
        } else {
          state.outputChannel.appendLine(
            `[DEBUG] Full parse in ${parseStats.parseTimeMs.toFixed(2)}ms (${parseStats.vendorId})`
          );
        }
      }
    }

    // Check if this scan is still current (not superseded by newer scan)
    if (state.scanVersions.get(uri) !== currentVersion) {
      if (state.debugMode) {
        state.outputChannel.appendLine(`[DEBUG] Scan cancelled (superseded): ${document.fileName}`);
      }
      return { kind: 'superseded' };
    }

    const diagnostics: vscode.Diagnostic[] = [];

    // Vendor hint (low confidence) and parser warnings, Information severity.
    // Added after suppression filtering: they are not rule findings.
    const notices: ScanNotice[] = [];
    const lowConfidenceNotice = vendorNotice(resolution);
    if (lowConfidenceNotice) notices.push(lowConfidenceNotice);
    // The scan includes this version's incremental parser notices and any
    // inheritance diagnostics. Reading the parser again would duplicate notices.
    notices.push(...parseWarningNotices(warnings, document.lineCount));
    const unsupported = unsupportedFormatWarning(warnings);
    const partial = hasPartialScan(warnings);
    const noStatements = !partial && !parsed?.firstStatement();
    if (unsupported || noStatements) {
      if (!unsupported) notices.push(noStatementsNotice);
      state.diagnosticCollection.set(document.uri, notices.flatMap((notice) => {
        const diagnostic = noticeToDiagnostic(document, notice);
        return diagnostic ? [diagnostic] : [];
      }));
      if (showStatus) updateStatusBar('notAnalyzed');
      return unsupported
        ? { kind: 'unsupported', reason: unsupported.message }
        : { kind: 'noStatements', reason: noStatementsNotice.message };
    }

    for (const result of results) {
      if (!result.passed && result.loc) {
        const startLine = result.loc.startLine;

        if (startLine >= 0 && startLine < document.lineCount) {
          const line = document.lineAt(startLine);
          const severity = mapSeverity(result.level);
          const rule = state.currentRuleMap.get(result.ruleId);
          const category = formatCategory(rule);

          // Apply category filter if set
          if (state.categoryFilter) {
            const ruleCats = rule?.category
              ? Array.isArray(rule.category)
                ? rule.category
                : [rule.category]
              : [];
            if (!ruleCats.includes(state.categoryFilter)) {
              continue; // Skip diagnostics not matching the filter
            }
          }

          const diagnostic = new vscode.Diagnostic(
            line.range,
            `[${result.ruleId}] (${category}) ${result.message}`,
            severity
          );
          diagnostic.source = 'SentriFlow';
          diagnostic.code = linkedDiagnosticCode(result.ruleId);
          diagnostics.push(diagnostic);

        }
      }
    }

    // Final check before setting diagnostics
    if (state.scanVersions.get(uri) !== currentVersion) {
      return { kind: 'superseded' };
    }

    const findings = diagnostics.length;
    for (const notice of notices) {
      const noticeDiagnostic = noticeToDiagnostic(document, notice);
      if (noticeDiagnostic) diagnostics.push(noticeDiagnostic);
    }

    state.diagnosticCollection.set(document.uri, diagnostics);
    if (showStatus) updateStatusForDiagnostics(diagnostics);

    if (state.debugMode) {
      state.outputChannel.appendLine(
        `[DEBUG] Scanned ${document.fileName}: ${findings} rule findings`
      );
    }
    return {
      kind: 'scanned',
      findings,
      ...(partial && { partial, parserRecovery: hasParserRecovery(warnings) }),
    };
  } catch (e) {
    if (showStatus) {
      state.statusBarItem.text = '$(error) SentriFlow';
      state.statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
      state.statusBarItem.tooltip = 'Scan error - click to retry';
    }

    if (state.debugMode) {
      state.outputChannel.appendLine(`[DEBUG] Scan error: ${e instanceof Error ? e.message : e}`);
    }
    state.diagnosticCollection.delete(document.uri);
    return { kind: 'failed' };
  }
}

/**
 * Status bar state for a document whose vendor could not be detected.
 */
function updateStatusBarUndetected(state: ReturnType<typeof getState>, reason: string): void {
  state.statusBarItem.text = '$(question) SentriFlow: no vendor';
  state.statusBarItem.backgroundColor = undefined;

  const tooltip = new vscode.MarkdownString();
  tooltip.isTrusted = true;
  tooltip.supportThemeIcons = true;
  tooltip.appendMarkdown('**SentriFlow**\n\n');
  tooltip.appendMarkdown(`$(question) **Vendor not detected:** ${reason}\n\n`);
  tooltip.appendMarkdown('No rules were run on this file.\n\n');
  tooltip.appendMarkdown('[$(server) Choose Vendor](command:sentriflow.selectVendor)');
  state.statusBarItem.tooltip = tooltip;
}

// ============================================================================
// Rescan Utilities
// ============================================================================

/**
 * Re-scan all open config documents after rule changes.
 */
export function rescanActiveEditor(): void {
  const state = getState();

  // Increment rules version to trigger index rebuild
  state.rulesVersion++;

  // Rescan all open documents with supported languages
  for (const doc of vscode.workspace.textDocuments) {
    if (SUPPORTED_LANGUAGES.includes(doc.languageId)) {
      scheduleScan(doc, 0);
    }
  }
}
