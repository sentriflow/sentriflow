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
import type { ParseWarning, VendorSchema } from '@sentriflow/core';
import { getState } from '../state/context';
import { runScan, mapSeverity, noticeToDiagnostic, linkedDiagnosticCode } from '../services/scanner';
import { hasParserRecovery, hasPartialScan, noStatementsNotice, parseWarningNotices, unsupportedDetection, unsupportedFormatWarning, vendorNotice } from '../services/vendorDetection';
import { NO_EDITOR_TEXT, SELECTION_DIAGNOSTIC_SOURCE, bulkScanFeedback, scanFeedback } from '../services/scanFeedback';
import type { BulkScanCounts, ScanFeedback, ScanOutcome } from '../services/scanFeedback';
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
function getConfiguredVendor(): VendorSchema | 'auto' {
  const config = vscode.workspace.getConfiguration('sentriflow');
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
  return override && isValidVendor(override) ? getVendor(override) : getConfiguredVendor();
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
  document?: vscode.TextDocument
): Promise<void> {
  if (feedback.revealProblems) {
    await revealProblems(keepEditorFocus);
  }
  const message = feedback.message;
  if (!message) return;
  const shown =
    message.level === 'warning'
      ? vscode.window.showWarningMessage(message.text, ...message.actions)
      : vscode.window.showInformationMessage(message.text, ...message.actions);
  void Promise.resolve(shown)
    .then(async (action) => {
      if (action === 'Show') {
        await revealProblems(keepEditorFocus);
      } else if (action === 'Select Vendor') {
        // The scanned file, not whichever editor is active when the button is clicked
        await vscode.commands.executeCommand('sentriflow.selectVendor', document?.uri);
      } else if (action === 'Show Log') {
        getState().outputChannel.show(true);
      }
    })
    .catch((e: unknown) => log(`Scan notification action failed: ${e instanceof Error ? e.message : String(e)}`));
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
            `[${result.ruleId}] (${category}) ${result.message}`,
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
): Promise<{ files: vscode.Uri[]; discoveryFailures: string[] }> {
  const files = new Map<string, vscode.Uri>();
  const discoveryFailures: string[] = [];

  for (const [key, uri] of new Map(uris.map((uri) => [uri.toString(), uri]))) {
    if (token.isCancellationRequested) break;

    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if ((stat.type & vscode.FileType.File) !== 0) {
        files.set(key, uri);
      } else if ((stat.type & vscode.FileType.Directory) !== 0) {
        const pattern = new vscode.RelativePattern(uri, folderPattern ?? '**/*');
        const foundFiles = await vscode.workspace.findFiles(
          pattern,
          '**/node_modules/**',
          undefined,
          token
        );

        for (const file of foundFiles) {
          if (folderPattern || isConfigFilePath(file.path)) files.set(file.toString(), file);
        }
      } else {
        discoveryFailures.push(`SentriFlow could not scan ${uri.fsPath}: could not determine the file type`);
      }
    } catch (e) {
      discoveryFailures.push(`SentriFlow could not access ${uri.fsPath}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  return { files: [...files.values()], discoveryFailures };
}

/** What an Explorer scan did with one file. */
type BulkFileResult =
  | { kind: 'scanned'; findings: number; partial?: boolean; parserRecovery?: boolean }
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
async function scanFileByUri(uri: vscode.Uri): Promise<BulkFileResult> {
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
  const { results, warnings, document: parsed } = scan(text, {
    vendor,
    rules: ruleSource(),
    engine: state.engine,
    suppressions: state.suppressionManager.scanOptions(uri),
  });

  const unsupported = unsupportedFormatWarning(warnings);
  const partial = hasPartialScan(warnings);
  const noStatements = !partial && !parsed?.firstStatement();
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

  // Build diagnostics
  const diagnostics: vscode.Diagnostic[] = [];

  for (const result of results) {
    if (!result.passed && result.loc) {
      const startLine = result.loc.startLine;

      if (startLine >= 0 && startLine < document.lineCount) {
        const line = document.lineAt(startLine);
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
            continue;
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

  const findings = diagnostics.length;
  appendScanWarnings(document, diagnostics, warnings);
  state.diagnosticCollection.set(uri, diagnostics);
  if (vscode.window.activeTextEditor?.document.uri.toString() === uri.toString()) {
    updateStatusForDiagnostics(diagnostics);
  }
  return {
    kind: 'scanned',
    findings,
    ...(partial && { partial, parserRecovery: hasParserRecovery(warnings) }),
  };
}

/**
 * Show the summary of an Explorer scan. Files that were not scanned are
 * always written to the output channel, by path and reason, so Show Log
 * lists them.
 */
async function showBulkScanSummary(counts: BulkScanCounts, notScanned: readonly string[]): Promise<void> {
  const state = getState();
  for (const line of notScanned) {
    state.outputChannel.appendLine(line);
  }
  log(
    `Bulk scan complete: ${counts.scanned} files scanned, ${counts.findings} findings, ` +
      `${counts.undetected} undetected, ${counts.tooLarge} too large, ${counts.failed} failed`
  );

  // Focus moves to the Problems view: the user started the scan from the Explorer
  await announceScanResult(bulkScanFeedback(counts, MAX_FILE_SIZE, autoReveal()), false);
}

// ============================================================================
// Bulk Scan Commands
// ============================================================================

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
  // Resolve URIs to scan
  const urisToProcess = selectedUris?.length ? selectedUris : uri ? [uri] : [];
  if (urisToProcess.length === 0) {
    vscode.window.showWarningMessage('SentriFlow: No files or folders selected');
    return;
  }

  // Run with progress; the summary is shown once the progress notification is gone
  const summary = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: 'SentriFlow: Scanning...',
      cancellable: true,
    },
    async (progress, token): Promise<{ counts: BulkScanCounts; notScanned: string[] } | undefined> => {
      // 1. Discover files
      progress.report({ message: 'Discovering files...' });
      const { files, discoveryFailures } = await collectFilesToScan(urisToProcess, token, folderPattern);

      if (token.isCancellationRequested) {
        vscode.window.showInformationMessage('SentriFlow: Scan cancelled');
        return;
      }

      if (files.length === 0 && discoveryFailures.length === 0) {
        vscode.window.showInformationMessage(
          folderPattern
            ? 'SentriFlow: No files matched the pattern.'
            : 'SentriFlow: No configuration files found. Use “SentriFlow: Scan Matching Files…” on the folder to check other filenames.'
        );
        return;
      }

      // 2. Scan each file
      let opened = 0;
      const counts = { scanned: 0, partial: 0, parserRecovery: false, findings: 0, undetected: 0, unsupported: 0, noStatements: 0, tooLarge: 0, failed: discoveryFailures.length };
      const notScanned = [...discoveryFailures];

      for (const fileUri of files) {
        if (token.isCancellationRequested) {
          // Count only the files scanned, and still log the ones that were not
          for (const line of notScanned) getState().outputChannel.appendLine(line);
          vscode.window.showInformationMessage(
            `SentriFlow: Scan cancelled (${counts.scanned}/${files.length} files scanned)`
          );
          return;
        }

        progress.report({
          message: `${opened + 1}/${files.length}: ${vscode.workspace.asRelativePath(fileUri)}`,
          increment: 100 / files.length,
        });

        try {
          const result = await scanFileByUri(fileUri);
          if (result.kind === 'scanned') {
            counts.scanned++;
            if (result.partial) counts.partial++;
            if (result.parserRecovery) counts.parserRecovery = true;
            counts.findings += result.findings;
          } else if (result.kind === 'undetected') {
            counts.undetected++;
            notScanned.push(`SentriFlow did not scan ${fileUri.fsPath}: vendor not detected (${result.reason})`);
          } else if (result.kind === 'unsupported' || result.kind === 'noStatements') {
            counts[result.kind]++;
            notScanned.push(`SentriFlow did not scan ${fileUri.fsPath}: ${result.reason}`);
          } else if (result.kind === 'tooLarge') {
            counts.tooLarge++;
            notScanned.push(
              `SentriFlow did not scan ${fileUri.fsPath}: ${result.size.toLocaleString('en-US')} characters, over the ${MAX_FILE_SIZE.toLocaleString('en-US')} limit`
            );
          }
        } catch (e) {
          counts.failed++;
          notScanned.push(`SentriFlow could not scan ${fileUri.fsPath}: ${e instanceof Error ? e.message : String(e)}`);
        }

        opened++;
      }

      return { counts, notScanned };
    }
  );

  // 3. Show summary
  if (summary) {
    await showBulkScanSummary(summary.counts, summary.notScanned);
  }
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
