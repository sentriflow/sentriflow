/**
 * Scanning Commands
 *
 * Commands for file and selection scanning.
 * Includes bulk scan functionality for multiple files/folders.
 */

import * as vscode from 'vscode';
import * as path from 'path';
import {
  detectVendorWithConfidence,
  getVendor,
  isValidVendor,
  scan,
} from '@sentriflow/core';
import type { IRule, ParseWarning, RuleResult, ScanSuppressions, VendorSchema } from '@sentriflow/core';
import { isFailedEvaluation } from '../../../reports/src/evaluation';
import type { ReportInput } from '../../../reports/src/model';
import { canSaveAssessmentReport, retainScanReport, saveRetainedAssessmentReport } from './assessmentReport';
import { addBulkFinding, BulkAssessment } from './bulkAssessment';
import type { BulkFileEvidence } from './bulkAssessment';
import { getState } from '../state/context';
import { runScan, mapSeverity, noticeToDiagnostic, linkedDiagnosticCode, ruleDiagnosticMessage } from '../services/scanner';
import { hasParserRecovery, hasPartialScan, isPartialScanNotice, noStatementsNotice, parseWarningNotices, unsupportedDetection, unsupportedFormatWarning, vendorNotice } from '../services/vendorDetection';
import { NO_EDITOR_TEXT, SELECTION_DIAGNOSTIC_SOURCE, bulkScanFeedback, scanFeedback } from '../services/scanFeedback';
import type { ScanFeedback, ScanOutcome } from '../services/scanFeedback';
import { FOLDER_SCAN_EXCLUDE, showScanCoverage } from '../ui/scanCoverage';
import type { ScanCoverageEntry } from '../ui/scanCoverage';
import { editorForCommand } from '../services/recentEditor';
import { getRuleById, ruleSource } from '../services/ruleManager';
import {
  formatCategory,
  isConfigFile as isConfigFilePath,
  MAX_FILE_SIZE,
} from '../utils/helpers';
import { updateStatusBar, updateStatusForDiagnostics } from '../ui/statusBar';

// ============================================================================
// Logging Helpers
// ============================================================================

/**
 * Log a debug message to the output channel.
 */
function log(message: string): void {
  const state = getState();
  if (state.debugMode) {
    state.outputChannel.appendLine(`[DEBUG] ${message}`);
  }
}

// ============================================================================
// Vendor Helpers
// ============================================================================

/**
 * Get the configured vendor from settings.
 * Returns 'auto' if automatic detection is enabled.
 */
function getConfiguredVendor(uri: vscode.Uri): VendorSchema | 'auto' {
  const config = vscode.workspace.getConfiguration('sentriflow', uri);
  const vendorSetting = config.get<string>('defaultVendor', 'auto');

  if (vendorSetting === 'auto') {
    return 'auto';
  }

  if (isValidVendor(vendorSetting)) {
    return getVendor(vendorSetting);
  }

  // Invalid vendor setting - fallback to auto
  log(`Invalid vendor setting: ${vendorSetting}, falling back to auto`);
  return 'auto';
}

/**
 * The vendor for a scan of part or all of a document outside the incremental
 * scanner: the vendor chosen for this file (Select Vendor), then the setting.
 * 'auto' means detect it from the text.
 */
function vendorForDocument(uri: vscode.Uri): VendorSchema | 'auto' {
  const override = getState().documentVendorOverrides.get(uri.toString());
  return override && isValidVendor(override) ? getVendor(override) : getConfiguredVendor(uri);
}

// ============================================================================
// Scan Feedback
// ============================================================================

/** The `sentriflow.revealResultsOnScan` setting: open Problems after a scan the user starts. */
function autoReveal(): boolean {
  return vscode.workspace.getConfiguration('sentriflow').get<boolean>('revealResultsOnScan', true) !== false;
}

/**
 * Open the Problems view. `workbench.action.problems.focus` always opens it
 * (the view's own toggle command would close it when it has focus). With
 * `keepEditorFocus`, focus goes back to the editor so typing goes on there.
 */
async function revealProblems(keepEditorFocus: boolean): Promise<void> {
  await vscode.commands.executeCommand('workbench.action.problems.focus');
  if (keepEditorFocus) {
    await vscode.commands.executeCommand('workbench.action.focusActiveEditorGroup');
  }
}

/**
 * Tell the user what a scan they started did: open the Problems view when the
 * feedback says so, then show the notification. Only the scan commands call
 * this; scans on open, edit and save never do. The notification's button is
 * handled when it is clicked, so the command does not wait for it.
 */
async function announceScanResult(
  feedback: ScanFeedback,
  keepEditorFocus: boolean,
  document?: vscode.TextDocument,
  bulk?: {
    showCoverage: () => Promise<void>;
    generateReport?: () => Promise<void>;
  },
): Promise<void> {
  if (feedback.revealProblems) {
    await revealProblems(keepEditorFocus);
  }
  const message = feedback.message;
  if (!message) return;
  const actions: string[] = [...message.actions];
  if (bulk) actions.push('View Coverage');
  if (bulk?.generateReport) actions.push('Generate Report');
  const shown =
    message.level === 'warning'
      ? vscode.window.showWarningMessage(message.text, ...actions)
      : vscode.window.showInformationMessage(message.text, ...actions);
  void Promise.resolve(shown)
    .then(async (action) => {
      if (action === 'Show') {
        await revealProblems(keepEditorFocus);
      } else if (action === 'Select Vendor') {
        // The scanned file, not whichever editor is active when the button is clicked
        await vscode.commands.executeCommand('sentriflow.selectVendor', document?.uri);
      } else if (action === 'Show Log') {
        getState().outputChannel.show(true);
      } else if (action === 'View Coverage') {
        await bulk?.showCoverage();
      } else if (action === 'Generate Report') {
        await bulk?.generateReport?.();
      }
    })
    .catch(() => log('Scan notification action failed.'));
}

// ============================================================================
// Single File Commands
// ============================================================================

/**
 * Scan a document the user asked about and say what the scan found: Scan
 * Configuration, and the rescan after Select Vendor or Set as Network Config.
 * Scans whatever the language.
 */
export async function scanAndAnnounce(document: vscode.TextDocument): Promise<void> {
  const outcome = runScan(document, true);
  await announceScanResult(
    scanFeedback('explicit', outcome, path.basename(document.fileName), autoReveal()),
    true,
    document
  );
}

/**
 * Command: Scan current file (editor context menu, Command Palette, status
 * bar, walkthrough). Scans whatever the language, then says what it found.
 */
export async function cmdScanFile(): Promise<void> {
  const editor = editorForCommand();
  if (!editor) {
    vscode.window.showWarningMessage(NO_EDITOR_TEXT);
    return;
  }
  await scanAndAnnounce(editor.document);
}

/**
 * Command: Scan current selection
 */
export async function cmdScanSelection(): Promise<void> {
  const editor = editorForCommand();

  if (!editor) {
    vscode.window.showWarningMessage(NO_EDITOR_TEXT);
    return;
  }

  const selection = editor.selection;
  if (selection.isEmpty) {
    vscode.window.showWarningMessage('SentriFlow: No text selected');
    return;
  }

  const outcome = scanSelection(editor, selection);
  await announceScanResult(scanFeedback('explicit', outcome, 'the selection', autoReveal()), true, editor.document);
}

/** Notices are shown alongside diagnostics but never counted as rule findings. */
function appendScanWarnings(
  document: vscode.TextDocument,
  diagnostics: vscode.Diagnostic[],
  warnings: readonly ParseWarning[],
): void {
  for (const notice of parseWarningNotices(warnings, document.lineCount)) {
    const diagnostic = noticeToDiagnostic(document, notice);
    if (diagnostic) diagnostics.push(diagnostic);
  }
}

/**
 * Scan the selected text and show its additional findings without replacing
 * results from a whole-file scan. Prefer the whole document for detection
 * when no vendor has been chosen.
 */
function scanSelection(editor: vscode.TextEditor, selection: vscode.Selection): ScanOutcome {
  const state = getState();
  const startLine = selection.start.line;

  // Parse and scan selection
  updateStatusBar('scanning');

  try {
    const text = editor.document.getText(selection);
    const collection = state.diagnosticCollection;
    const uri = editor.document.uri;
    const existingDiagnostics = collection.has(uri) ? collection.get(uri) : undefined;
    const whole = existingDiagnostics?.filter((d) => d.source !== SELECTION_DIAGNOSTIC_SOURCE) ?? [];

    // Determine vendor for selection parsing: the vendor chosen for this file
    // (Select Vendor), then the setting, then detection
    const vendorOption = vendorForDocument(editor.document.uri);
    const detection = vendorOption === 'auto' ? detectVendorWithConfidence(editor.document.getText()) : undefined;
    const vendor = vendorOption === 'auto' ? detection?.vendor : vendorOption;
    if (!vendor) {
      const reason = detection?.reason ?? 'unknown';
      updateStatusForDiagnostics(existingDiagnostics);
      return { kind: unsupportedDetection(reason) ? 'unsupported' : 'undetected', reason };
    }

    // A snippet starting at the selection's first line; no suppressions apply
    const { results, warnings } = scan(text, {
      vendor,
      rules: ruleSource(),
      engine: state.engine,
      source: 'snippet',
      startLine,
      suppressions: false,
    });
    const unsupported = unsupportedFormatWarning(warnings);
    if (unsupported) {
      updateStatusForDiagnostics(existingDiagnostics);
      return { kind: 'unsupported', reason: unsupported.message };
    }

    const diagnostics: vscode.Diagnostic[] = [];

    for (const result of results) {
      if (!result.passed && result.loc) {
        // The parser already counts lines from the selection start (its startLine option)
        const absoluteLine = result.loc.startLine;

        if (absoluteLine < editor.document.lineCount) {
          const line = editor.document.lineAt(absoluteLine);
          const severity = mapSeverity(result.level);
          const rule = getRuleById(result.ruleId);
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
            ruleDiagnosticMessage(result, category),
            severity
          );
          diagnostic.source = 'SentriFlow';
          diagnostic.code = linkedDiagnosticCode(result.ruleId);
          diagnostics.push(diagnostic);
        }
      }
    }

    const findings = diagnostics.length;
    appendScanWarnings(editor.document, diagnostics, warnings);
    const partial = hasPartialScan(warnings) || hasPartialScan(whole);
    const key = (d: vscode.Diagnostic): string =>
      `${d.range.start.line}:${typeof d.code === 'object' ? d.code.value : d.code}`;
    const fullKeys = new Set(whole.map(key));
    const additional = diagnostics.filter((d) => !fullKeys.has(key(d)));
    for (const diagnostic of additional) diagnostic.source = SELECTION_DIAGNOSTIC_SOURCE;
    const combined = whole.concat(additional);
    if (combined.length > 0 || existingDiagnostics?.length === 0) {
      collection.set(uri, combined);
    } else {
      collection.delete(uri);
    }
    state.currentVendor = vendor;
    updateStatusForDiagnostics(collection.has(uri) ? combined : undefined);
    return {
      kind: 'scanned',
      findings,
      ...(partial && { partial, parserRecovery: hasParserRecovery(warnings) || hasParserRecovery(whole) }),
    };
  } catch (e) {
    updateStatusBar('error');
    log(`Selection scan error: ${e instanceof Error ? e.message : e}`);
    return { kind: 'failed' };
  }
}

// ============================================================================
// Bulk Scan Helpers
// ============================================================================

/**
 * Scan files selected directly and discover known config files in selected folders.
 * A selection can include both a folder and files already found under it.
 */
async function collectFilesToScan(
  uris: vscode.Uri[],
  token: vscode.CancellationToken,
  folderPattern?: string
): Promise<{ files: vscode.Uri[]; entries: ScanCoverageEntry[]; failures: number; folderPaths: Map<string, string> }> {
  const files = new Map<string, vscode.Uri>();
  const excluded = new Map<string, vscode.Uri>();
  const folderPaths = new Map<string, string>();
  const entries: ScanCoverageEntry[] = [];

  for (const uri of uris) {
    if (token.isCancellationRequested) break;

    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if ((stat.type & vscode.FileType.File) !== 0) {
        files.set(uri.toString(), uri);
      } else if ((stat.type & vscode.FileType.Directory) !== 0) {
        const pattern = new vscode.RelativePattern(uri, folderPattern ?? '**/*');
        const foundFiles = await vscode.workspace.findFiles(pattern, FOLDER_SCAN_EXCLUDE, undefined, token);

        for (const file of foundFiles) {
          const key = file.toString();
          if (folderPattern || isConfigFilePath(file.path)) {
            files.set(key, file);
            if (!folderPaths.has(key)) folderPaths.set(key, path.posix.relative(uri.path, file.path));
          } else {
            excluded.set(key, file);
          }
        }
      } else {
        const detail = 'Could not determine the file type.';
        entries.push({
          uri, status: 'Discovery failed', detail,
          logLine: `SentriFlow could not scan ${uri.fsPath}: could not determine the file type`,
        });
      }
    } catch (e) {
      const detail = e instanceof Error ? e.message : String(e);
      entries.push({
        uri, status: 'Discovery failed', detail,
        logLine: `SentriFlow could not access ${uri.fsPath}: ${detail}`,
      });
    }
  }

  const failures = entries.length;
  for (const [key, uri] of excluded) {
    if (files.has(key)) continue;
    entries.push({
      uri,
      status: 'Skipped',
      detail: 'Not a recognized configuration filename. Select directly in the Explorer or use Scan Matching Files to scan it.',
    });
  }
  return { files: [...files.values()], entries, failures, folderPaths };
}

/** What an Explorer scan did with one file. */
type BulkFileResult =
  | {
      kind: 'scanned';
      findings: number;
      vendor: string;
      partialReasons: string[];
      parserRecovery: boolean;
      evaluationIncomplete: boolean;
      reportSuppressionFailed: boolean;
      hasStatements: boolean;
      suppressed: number;
      evidence?: BulkFileEvidence;
    }
  | { kind: 'undetected' | 'unsupported' | 'noStatements'; reason: string }
  | { kind: 'tooLarge'; size: number };

/**
 * Scan a single file by URI and add diagnostics.
 * Uses core's scan() with its plain parser (no incremental caching for batch).
 * Respects existing suppressions for the file, and the vendor chosen for it.
 * A scanned file reports its findings: rule diagnostics after suppression,
 * every severity. A file whose vendor is not detected, or that is too large,
 * is not scanned and says why.
 */
async function scanFileByUri(
  uri: vscode.Uri,
  categoryFilter: string | undefined,
  snapshotSuppressions?: (uri: vscode.Uri) => ScanSuppressions,
): Promise<BulkFileResult> {
  const state = getState();

  // Open document to get TextDocument (needed for suppression checks)
  const document = await vscode.workspace.openTextDocument(uri);
  const text = document.getText();

  // Skip empty files
  if (text.trim().length === 0) {
    state.diagnosticCollection.delete(uri);
    if (vscode.window.activeTextEditor?.document.uri.toString() === uri.toString()) updateStatusBar('notAnalyzed');
    return { kind: 'noStatements', reason: 'The file is empty.' };
  }

  // Skip oversized files
  if (text.length > MAX_FILE_SIZE) {
    return { kind: 'tooLarge', size: text.length };
  }

  // The vendor chosen for this file, then the setting, then detection
  const vendorOption = vendorForDocument(uri);
  const detection = vendorOption === 'auto' ? detectVendorWithConfidence(text) : null;
  const vendor = vendorOption === 'auto' ? detection?.vendor : vendorOption;
  if (!vendor) {
    // Do not guess Cisco IOS: show a hint instead of running rules
    const reason = detection?.reason ?? 'unknown';
    const kind = unsupportedDetection(reason) ? 'unsupported' : 'undetected';
    const notice = vendorNotice({ kind, reason });
    const hint = notice ? noticeToDiagnostic(document, notice) : null;
    state.diagnosticCollection.set(uri, hint ? [hint] : []);
    if (vscode.window.activeTextEditor?.document.uri.toString() === uri.toString()) {
      updateStatusForDiagnostics(hint ? [hint] : undefined);
    }
    return { kind, reason };
  }

  // Parse, run the rules, then drop findings suppressed by inline
  // sentriflow-disable comments or .sentriflow-suppressions.json
  const matchesCategory = (rule: IRule | undefined): boolean => {
    if (!categoryFilter) return true;
    const categories = rule?.category;
    return Array.isArray(categories) ? categories.includes(categoryFilter) : categories === categoryFilter;
  };
  const rules = ruleSource();
  const executor = state.engine.getExecutor();
  let selectedRules: readonly IRule[] = [];
  const timeoutCount = (): number => executor
    ? selectedRules.reduce((total, rule) => total + executor.getTimeoutCount(rule.id), 0)
    : 0;
  let timeoutsBefore = 0;
  let hadDisabledRules = false;
  let scanRules: ReadonlyMap<string, IRule> | undefined;

  let reportSuppressionFailed = false;
  let suppressions: ScanSuppressions | undefined;
  if (snapshotSuppressions) {
    try {
      suppressions = snapshotSuppressions(uri);
    } catch {
      reportSuppressionFailed = true;
    }
  }
  const { results, suppressed, warnings, document: parsed } = scan(text, {
    vendor,
    rules: {
      forVendor(vendorId) {
        selectedRules = rules.forVendor(vendorId);
        scanRules = state.currentRuleMap;
        hadDisabledRules = executor !== null && selectedRules.some((rule) => executor.isDisabled(rule.id));
        // Core's executor records timeouts even when the check returns a result.
        timeoutsBefore = timeoutCount();
        return selectedRules;
      },
    },
    engine: state.engine,
    suppressions: suppressions ?? state.suppressionManager.scanOptions(uri),
  });

  const unsupported = unsupportedFormatWarning(warnings);
  const partial = hasPartialScan(warnings);
  const hasStatements = parsed?.firstStatement() !== undefined;
  const noStatements = !partial && !hasStatements;
  if (unsupported || noStatements) {
    const notices: vscode.Diagnostic[] = [];
    appendScanWarnings(document, notices, warnings);
    if (!unsupported) {
      const notice = noticeToDiagnostic(document, noStatementsNotice);
      if (notice) notices.push(notice);
    }
    state.diagnosticCollection.set(uri, notices);
    if (vscode.window.activeTextEditor?.document.uri.toString() === uri.toString()) {
      updateStatusForDiagnostics(notices);
    }
    return unsupported
      ? { kind: 'unsupported', reason: unsupported.message }
      : { kind: 'noStatements', reason: noStatementsNotice.message };
  }

  const incompleteResult = (result: RuleResult): boolean =>
    typeof result.passed !== 'boolean' || isFailedEvaluation(result);
  const evaluationIncomplete = !selectedRules.some(matchesCategory) || hadDisabledRules || timeoutCount() > timeoutsBefore
    || results.some(incompleteResult) || suppressed.some(({ result }) => incompleteResult(result));

  // Use the same category check for diagnostics and report evidence.
  const validLine = (line: number): boolean => Number.isInteger(line) && line >= 0 && line < document.lineCount;
  const diagnostics: vscode.Diagnostic[] = [];
  const evidence: BulkFileEvidence | undefined = snapshotSuppressions && !reportSuppressionFailed && hasStatements
    ? { results: [], rules: new Map() }
    : undefined;

  let findings = 0;
  for (const result of results) {
    if (result.passed) continue;
    const rule = scanRules?.get(result.ruleId);
    if (!matchesCategory(rule)) continue;

    const line = result.loc?.startLine;
    const located = line !== undefined && validLine(line);
    if (located) {
      const diagnostic = new vscode.Diagnostic(
        document.lineAt(line).range,
        ruleDiagnosticMessage(result, formatCategory(rule)),
        mapSeverity(result.level),
      );
      diagnostic.source = 'SentriFlow';
      diagnostic.code = linkedDiagnosticCode(result.ruleId);
      diagnostics.push(diagnostic);
    }
    if (!incompleteResult(result)) {
      if (located) findings++;
      // Like the CLI, the report keeps a finding without a valid line; Problems cannot show it.
      if (evidence) addBulkFinding(evidence, located ? result : { ...result, loc: undefined }, rule);
    }
  }

  appendScanWarnings(document, diagnostics, warnings);
  state.diagnosticCollection.set(uri, diagnostics);
  if (vscode.window.activeTextEditor?.document.uri.toString() === uri.toString()) {
    updateStatusForDiagnostics(diagnostics);
  }
  return {
    kind: 'scanned',
    findings,
    vendor: vendor.name,
    partialReasons: [...new Set(warnings.filter(isPartialScanNotice).map((warning) => warning.message))],
    parserRecovery: hasParserRecovery(warnings),
    evaluationIncomplete,
    reportSuppressionFailed,
    hasStatements,
    suppressed: evidence ? suppressed.filter(({ result }) =>
      !result.passed && !incompleteResult(result) && matchesCategory(scanRules?.get(result.ruleId))
    ).length : 0,
    evidence,
  };
}

function describeBulkFile(
  uri: vscode.Uri,
  result: BulkFileResult,
): ScanCoverageEntry {
  if (result.kind === 'scanned') {
    const findingLabel = result.findings === 1 ? 'finding' : 'findings';
    const reasons = [...result.partialReasons];
    if (result.evaluationIncomplete) reasons.push('Rule evaluation was incomplete.');
    const partial = reasons.length > 0;
    if (result.reportSuppressionFailed) reasons.push('Workspace suppressions could not be verified for reporting.');
    return {
      uri,
      status: partial ? 'Partial' : 'Analyzed',
      detail: [`${result.vendor}, ${result.findings} ${findingLabel}.`, ...reasons].join(' '),
    };
  }

  let detail: string;
  if (result.kind === 'undetected') {
    detail = `vendor not detected (${result.reason})`;
  } else if (result.kind === 'tooLarge') {
    detail = `${result.size.toLocaleString('en-US')} characters, over the ${MAX_FILE_SIZE.toLocaleString('en-US')} limit`;
  } else {
    detail = result.reason;
  }
  return {
    uri,
    status: 'Skipped',
    detail,
    selectVendor: result.kind === 'undetected',
    logLine: `SentriFlow did not scan ${uri.fsPath}: ${detail}`,
  };
}

/**
 * Command: Scan multiple files/folders from explorer context menu.
 * @param uri - The right-clicked URI
 * @param selectedUris - All selected URIs (includes the clicked one)
 */
export async function cmdScanBulk(
  uri?: vscode.Uri,
  selectedUris?: vscode.Uri[],
  folderPattern?: string
): Promise<void> {
  const selection = selectedUris?.length ? selectedUris : uri ? [uri] : [];
  const scope = [...new Map(selection.map((target) => [target.toString(), target])).values()];
  if (scope.length === 0) {
    vscode.window.showWarningMessage('SentriFlow: No files or folders selected');
    return;
  }

  const categoryFilter = getState().categoryFilter;
  const isLocal = (target: vscode.Uri): boolean => target.scheme === 'file' && !target.authority;
  const localScope = canSaveAssessmentReport() && scope.every(isLocal);
  const { feedback, entries, report } = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: 'SentriFlow: Scanning...',
      cancellable: true,
    },
    async (progress, token): Promise<{
      feedback: ScanFeedback;
      entries: ScanCoverageEntry[];
      report?: ReportInput;
    }> => {
      progress.report({ message: 'Discovering files...' });
      const { files, entries, failures, folderPaths } = await collectFilesToScan(scope, token, folderPattern);
      const discoveryCancelled = token.isCancellationRequested;
      const assessment = localScope && !discoveryCancelled && files.every(isLocal)
        ? new BulkAssessment()
        : undefined;
      const snapshotSuppressions = assessment ? getState().suppressionManager.createScanOptionsSnapshot() : undefined;
      const counts = {
        scanned: 0, partial: 0, parserPartial: 0, parserRecovery: false, evaluationIncomplete: 0, findings: 0,
        undetected: 0, unsupported: 0, noStatements: 0, tooLarge: 0, failed: failures,
      };

      let analyzed = 0;
      let reportSuppressionFailed = false;
      let processed = 0;
      for (const file of files) {
        if (token.isCancellationRequested) break;

        progress.report({
          message: `${processed + 1}/${files.length}: ${vscode.workspace.asRelativePath(file)}`,
          increment: 100 / files.length,
        });

        const folderPath = folderPaths.get(file.toString());
        try {
          const result = await scanFileByUri(file, categoryFilter, snapshotSuppressions);
          entries.push(describeBulkFile(file, result));
          if (result.kind === 'scanned') {
            if (result.hasStatements) analyzed++;
            reportSuppressionFailed ||= result.reportSuppressionFailed;
            const partial = result.partialReasons.length > 0 || result.evaluationIncomplete;
            counts.scanned++;
            if (partial) counts.partial++;
            if (result.partialReasons.length) counts.parserPartial++;
            if (result.parserRecovery) counts.parserRecovery = true;
            if (result.evaluationIncomplete) counts.evaluationIncomplete++;
            counts.findings += result.findings;
            assessment?.addFile(file, {
              vendor: result.vendor,
              state: partial ? 'partial' : 'scanned',
              results: result.evidence?.results ?? [],
              suppressed: result.suppressed,
            }, folderPath, result.evidence);
          } else {
            counts[result.kind]++;
            assessment?.addFile(file, {
              state: result.kind,
              results: [],
            }, folderPath);
          }
        } catch (e) {
          const detail = e instanceof Error ? e.message : String(e);
          entries.push({
            uri: file, status: 'Skipped', detail,
            logLine: `SentriFlow could not scan ${file.fsPath}: ${detail}`,
          });
          counts.failed++;
          assessment?.addFile(file, { state: 'error', results: [] }, folderPath);
        }

        processed++;
      }

      if (token.isCancellationRequested || discoveryCancelled || processed < files.length) {
        for (const file of files.slice(processed)) {
          entries.push({ uri: file, status: 'Not reached', detail: 'Scan cancelled before this file was analyzed.' });
        }
        return {
          entries,
          feedback: {
            revealProblems: false,
            message: {
              level: 'info',
              text: discoveryCancelled
                ? 'SentriFlow: Scan cancelled during file discovery'
                : `SentriFlow: Scan cancelled (${counts.scanned}/${files.length} files scanned)`,
              actions: [],
            },
          },
        };
      }

      if (files.length === 0 && failures === 0) {
        return {
          entries,
          feedback: {
            revealProblems: false,
            message: {
              level: 'info',
              text: folderPattern
                ? 'SentriFlow: No files matched the pattern.'
                : 'SentriFlow: No configuration files found. Use “SentriFlow: Scan Matching Files…” on the folder to check other filenames.',
              actions: [],
            },
          },
        };
      }

      log(
        `Bulk scan complete: ${counts.scanned} files scanned, ${counts.findings} findings, ` +
          `${counts.undetected} undetected, ${counts.tooLarge} too large, ${counts.failed} failed`
      );
      return {
        entries,
        feedback: bulkScanFeedback(counts, MAX_FILE_SIZE, autoReveal()),
        report: analyzed > 0 && !reportSuppressionFailed && canSaveAssessmentReport()
          ? assessment?.finish(failures, Boolean(categoryFilter))
          : undefined,
      };
    }
  );

  for (const entry of entries) {
    if (entry.logLine) getState().outputChannel.appendLine(entry.logLine);
  }
  // Focus moves to the Problems view when requested. Coverage opens only on demand.
  // The notification and Coverage view keep only a key, not the scan's findings.
  const reportKey = report ? retainScanReport(report) : undefined;
  const generateReport = reportKey === undefined ? undefined : () => saveRetainedAssessmentReport(reportKey);
  await announceScanResult(feedback, false, undefined, {
    showCoverage: () => showScanCoverage(
      scope,
      folderPattern,
      entries,
      (target) => cmdScanBulk(undefined, target ? [target] : scope, folderPattern),
      generateReport,
    ),
    generateReport,
  });
}

export async function cmdScanMatchingFiles(folder?: vscode.Uri): Promise<void> {
  if (!folder) return;
  const pattern = await vscode.window.showInputBox({
    title: 'SentriFlow: Scan Matching Files',
    prompt: 'Enter a filename pattern relative to the selected folder.',
    placeHolder: '**/*.backup',
    validateInput: (value) => value.trim() ? undefined : 'Enter a filename pattern.',
  });
  if (pattern?.trim()) await cmdScanBulk(folder, undefined, pattern.trim());
}

// ============================================================================
// Language/Debug Commands
// ============================================================================

/**
 * Command: Set current file language to network-config, then scan the file
 * and say what the scan found
 */
export async function cmdSetLanguage(): Promise<void> {
  const editor = editorForCommand();
  if (!editor) {
    vscode.window.showWarningMessage(NO_EDITOR_TEXT);
    return;
  }
  const document = await vscode.languages.setTextDocumentLanguage(
    editor.document,
    'network-config'
  );
  // Say what the scan found (an untitled document: save it first), not only
  // that the language changed
  await scanAndAnnounce(document);
}

/**
 * Command: Toggle debug logging mode
 */
export async function cmdToggleDebug(): Promise<void> {
  const state = getState();
  state.debugMode = !state.debugMode;

  // Update the setting to keep in sync
  const config = vscode.workspace.getConfiguration('sentriflow');
  await config.update('debug', state.debugMode, vscode.ConfigurationTarget.Global);

  vscode.window.showInformationMessage(
    `SentriFlow: Debug logging ${state.debugMode ? 'enabled' : 'disabled'}`
  );

  if (state.debugMode) {
    state.outputChannel.show();
  }
}
