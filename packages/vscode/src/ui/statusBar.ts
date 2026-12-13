/**
 * Status Bar Module
 *
 * Manages the SentriFlow status bar items showing scan status and vendor info.
 * Updates visual indicators based on diagnostic results and configuration.
 */

import * as vscode from 'vscode';
import { getState } from '../state/context';
import { SELECTION_DIAGNOSTIC_SOURCE } from '../services/scanFeedback';
import { getDisabledRulesSet } from '../services/ruleManager';
import { AUTOMATIC_SIZE_LIMIT_CODE, getVendorUndetectedReason, hasPartialScan, NO_CONFIGURATION_STATEMENTS_CODE, UNSUPPORTED_FORMAT_CODE, unsupportedDetection, VENDOR_UNDETECTED_CODE } from '../services/vendorDetection';

// ============================================================================
// Configuration Helpers
// ============================================================================

/**
 * Check if vendor should be shown in status bar based on configuration.
 */
function shouldShowVendorInStatusBar(): boolean {
  const config = vscode.workspace.getConfiguration('sentriflow');
  return config.get<boolean>('showVendorInStatusBar', true);
}

// ============================================================================
// Status Bar Updates
// ============================================================================

/** Rebuild status from the diagnostics actually visible for the active document. */
export function updateStatusForDiagnostics(diagnostics: readonly vscode.Diagnostic[] | undefined): void {
  const whole = diagnostics?.filter(({ source }) => source !== SELECTION_DIAGNOSTIC_SOURCE);
  if (!whole || whole.some(({ code }) =>
    code === UNSUPPORTED_FORMAT_CODE || code === NO_CONFIGURATION_STATEMENTS_CODE || code === AUTOMATIC_SIZE_LIMIT_CODE || code === VENDOR_UNDETECTED_CODE
  )) {
    updateStatusBar('notAnalyzed');
    return;
  }
  if (hasPartialScan(whole) || (whole.length === 0 && hasPartialScan(diagnostics ?? []))) {
    updateStatusBar('partial');
    return;
  }
  if (whole.length === 0 && diagnostics?.length) {
    updateStatusBar('notAnalyzed');
    return;
  }
  const errors = whole.filter((d) => d.severity === vscode.DiagnosticSeverity.Error).length;
  const warnings = whole.filter((d) => d.severity === vscode.DiagnosticSeverity.Warning).length;
  if (errors === 0 && warnings === 0 && whole.length > 0) {
    updateStatusBar('review');
  } else {
    updateStatusBar('ready', errors, warnings);
  }
}

/**
 * Update the main status bar item based on scan state.
 *
 * @param statusState - Current scan status
 * @param errors - Number of error diagnostics (for ready state)
 * @param warnings - Number of warning diagnostics (for ready state)
 */
export function updateStatusBar(
  statusState: 'ready' | 'partial' | 'scanning' | 'notAnalyzed' | 'review' | 'error',
  errors = 0,
  warnings = 0
): void {
  const state = getState();
  const { statusBarItem, currentVendor } = state;

  // Count disabled items for tooltip
  const disabledRulesCount = getDisabledRulesSet().size;

  switch (statusState) {
    case 'scanning':
      statusBarItem.text = '$(sync~spin) SentriFlow';
      statusBarItem.backgroundColor = undefined;
      statusBarItem.tooltip = 'Scanning configuration...';
      break;

    case 'error':
      statusBarItem.text = '$(error) SentriFlow';
      statusBarItem.backgroundColor = new vscode.ThemeColor(
        'statusBarItem.errorBackground'
      );
      statusBarItem.tooltip = 'Scan error - click to retry';
      break;

    case 'notAnalyzed':
      statusBarItem.text = '$(circle-slash) SentriFlow: Not analyzed';
      statusBarItem.backgroundColor = undefined;
      statusBarItem.tooltip = 'No full scan result. Click to scan, or check Problems for guidance.';
      break;

    case 'review':
      statusBarItem.text = '$(info) SentriFlow: Review';
      statusBarItem.backgroundColor = undefined;
      statusBarItem.tooltip = 'Check Problems for informational findings, parser warnings or vendor notices.';
      break;

    case 'partial':
      statusBarItem.text = '$(warning) SentriFlow: Partial';
      statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      statusBarItem.tooltip = 'Partial scan. Check Problems for parser and inheritance warnings.';
      break;

    case 'ready': {
      // Build rich markdown tooltip
      const tooltip = new vscode.MarkdownString();
      tooltip.isTrusted = true;
      tooltip.supportThemeIcons = true;
      tooltip.appendMarkdown('**SentriFlow**\n\n');

      if (errors > 0) {
        statusBarItem.text = `$(error) SentriFlow: ${errors}`;
        statusBarItem.backgroundColor = new vscode.ThemeColor(
          'statusBarItem.errorBackground'
        );
        tooltip.appendMarkdown(`$(error) **Errors:** ${errors}\n\n`);
        tooltip.appendMarkdown(`$(warning) **Warnings:** ${warnings}\n\n`);
      } else if (warnings > 0) {
        statusBarItem.text = `$(warning) SentriFlow: ${warnings}`;
        statusBarItem.backgroundColor = new vscode.ThemeColor(
          'statusBarItem.warningBackground'
        );
        tooltip.appendMarkdown(`$(warning) **Warnings:** ${warnings}\n\n`);
      } else {
        statusBarItem.text = '$(check) SentriFlow';
        statusBarItem.backgroundColor = undefined;
        tooltip.appendMarkdown('$(check) **No error or warning findings**\n\n');
      }

      // Add disabled rules info if any
      if (disabledRulesCount > 0) {
        tooltip.appendMarkdown(
          `$(circle-slash) **Disabled Rules:** ${disabledRulesCount}\n\n`
        );
      }

      // Add suppression count if any
      const suppressionCount = state.suppressionManager.getSuppressionCount();
      if (suppressionCount > 0) {
        tooltip.appendMarkdown(
          `$(eye-closed) **Suppressions:** ${suppressionCount}\n\n`
        );
      }

      // Add vendor info
      if (currentVendor) {
        tooltip.appendMarkdown(
          `$(server) **Vendor:** ${currentVendor.name}\n\n`
        );
      }

      tooltip.appendMarkdown('---\n\n');
      tooltip.appendMarkdown('[$(search) Scan](command:sentriflow.scan) · ');
      tooltip.appendMarkdown(
        '[$(list-tree) Rules](command:sentriflow.focusRulesView) · '
      );
      tooltip.appendMarkdown(
        '[$(eye-closed) Suppressions](command:sentriflow.focusSuppressionsView) · '
      );
      tooltip.appendMarkdown(
        '[$(circle-slash) Disabled](command:sentriflow.showDisabled)'
      );

      statusBarItem.tooltip = tooltip;
      break;
    }
  }

  // Update vendor status bar whenever main status changes
  updateVendorStatusBar();
}

/**
 * Update the vendor status bar item.
 * Shows current vendor and detection mode.
 */
export function updateVendorStatusBar(): void {
  const state = getState();
  const { vendorStatusBarItem, currentVendor, documentVendorOverrides } = state;

  if (!shouldShowVendorInStatusBar()) {
    vendorStatusBarItem.hide();
    return;
  }

  vendorStatusBarItem.show();

  // Check for per-document override on active editor
  const activeEditor = vscode.window.activeTextEditor;
  const uri = activeEditor?.document.uri.toString();
  const hasOverride = uri ? documentVendorOverrides.has(uri) : false;

  // Build rich markdown tooltip
  const tooltip = new vscode.MarkdownString();
  tooltip.isTrusted = {
    enabledCommands: ['sentriflow.selectVendor', 'sentriflow.explainVendorDetection'],
  };
  tooltip.supportThemeIcons = true;

  const undetectedReason = uri && !hasOverride ? getVendorUndetectedReason(uri) : undefined;

  if (undetectedReason !== undefined) {
    // Auto-detection failed: no rules run until the user picks a vendor
    vendorStatusBarItem.text = '$(question) Vendor: undetected';
    tooltip.appendMarkdown('**Vendor:** not detected\n\n');
    tooltip.appendMarkdown(`$(warning) *${undetectedReason}*\n\n`);
    tooltip.appendMarkdown(unsupportedDetection(undetectedReason)
      ? 'This configuration was not analyzed.\n\n'
      : 'No rules are run on this file until you choose a vendor.\n\n');
  } else if (hasOverride) {
    // Per-document override is active
    const vendorName = currentVendor?.name ?? 'Unknown';
    vendorStatusBarItem.text = `$(server) ${vendorName} (override)`;
    tooltip.appendMarkdown(`**Vendor:** ${vendorName}\n\n`);
    tooltip.appendMarkdown('$(pin) *Override set for this file*\n\n');
  } else {
    const config = vscode.workspace.getConfiguration('sentriflow');
    const vendorSetting = config.get<string>('defaultVendor', 'auto');

    if (vendorSetting === 'auto') {
      if (currentVendor) {
        // Auto mode with detected vendor
        vendorStatusBarItem.text = `$(server) ${currentVendor.name}`;
        tooltip.appendMarkdown(`**Vendor:** ${currentVendor.name}\n\n`);
        tooltip.appendMarkdown('$(info) *Auto-detected from configuration*\n\n');
      } else {
        // Auto mode, no detection yet
        vendorStatusBarItem.text = '$(server) Auto';
        tooltip.appendMarkdown('**Vendor:** Auto-detect\n\n');
        tooltip.appendMarkdown(
          '$(info) *Open a config file to detect vendor*\n\n'
        );
      }
    } else {
      // Global manual vendor selection
      const vendorName = currentVendor?.name ?? vendorSetting;
      vendorStatusBarItem.text = `$(server) ${vendorName}`;
      tooltip.appendMarkdown(`**Vendor:** ${vendorName}\n\n`);
      tooltip.appendMarkdown('$(gear) *Globally configured*\n\n');
    }
  }

  tooltip.appendMarkdown('---\n\n');
  tooltip.appendMarkdown('[$(server) Change Vendor](command:sentriflow.selectVendor) · ');
  tooltip.appendMarkdown('[Explain Vendor Detection](command:sentriflow.explainVendorDetection)');

  vendorStatusBarItem.tooltip = tooltip;
}

// ============================================================================
// Status Bar Creation
// ============================================================================

/**
 * Create and configure the main status bar item.
 * @returns The configured status bar item
 */
export function createStatusBarItem(): vscode.StatusBarItem {
  const statusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    100
  );
  statusBarItem.command = 'sentriflow.scan';
  statusBarItem.tooltip = 'Click to scan current file';
  statusBarItem.show();
  return statusBarItem;
}

/**
 * Create and configure the vendor status bar item.
 * @returns The configured vendor status bar item
 */
export function createVendorStatusBarItem(): vscode.StatusBarItem {
  const vendorStatusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    99
  );
  vendorStatusBarItem.command = 'sentriflow.selectVendor';
  vendorStatusBarItem.tooltip = 'Click to change vendor';
  vendorStatusBarItem.show();
  return vendorStatusBarItem;
}
