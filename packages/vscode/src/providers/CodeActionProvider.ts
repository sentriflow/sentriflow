/**
 * SentriFlow Code Action Provider
 *
 * Provides quick fix actions for SentriFlow diagnostics.
 * Allows users to suppress diagnostics via the quick fix menu (Cmd+. / Ctrl+.).
 */

import * as vscode from 'vscode';
import { builtInRuleDocsUrl } from '@sentriflow/rules-default';
import { isBuiltInRule } from '../frameworks/bundled';
import { getRuleById } from '../services/ruleManager';
import { SELECTION_DIAGNOSTIC_SOURCE } from '../services/scanFeedback';
import { VENDOR_NOTICE_SOURCE } from '../services/vendorDetection';
import { ruleIdOf } from '../services/diagnosticCode';

/**
 * Code action provider for SentriFlow diagnostics.
 * Offers rule guidance and suppression options in the quick fix menu.
 */
export class SentriFlowCodeActionProvider implements vscode.CodeActionProvider {
  /**
   * Supported code action kinds.
   */
  public static readonly providedCodeActionKinds = [
    vscode.CodeActionKind.QuickFix,
  ];

  /**
   * Provide code actions for SentriFlow diagnostics.
   */
  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];

    for (const diagnostic of context.diagnostics) {
      // Vendor-detection notice: offer to choose the vendor for this file
      if (diagnostic.source === VENDOR_NOTICE_SOURCE) {
        const chooseVendor = new vscode.CodeAction(
          'Choose vendor for this file...',
          vscode.CodeActionKind.QuickFix
        );
        chooseVendor.command = {
          command: 'sentriflow.selectVendor',
          title: 'Select Vendor',
          arguments: [document.uri],
        };
        chooseVendor.diagnostics = [diagnostic];
        chooseVendor.isPreferred = true;
        actions.push(chooseVendor);
        continue;
      }

      // Only process SentriFlow diagnostics
      const selection = diagnostic.source === SELECTION_DIAGNOSTIC_SOURCE;
      if (diagnostic.source !== 'SentriFlow' && !selection) {
        continue;
      }

      const ruleId = ruleIdOf(diagnostic.code);
      if (!ruleId) {
        continue;
      }

      const rule = getRuleById(ruleId);
      const docsUrl = rule && isBuiltInRule(rule) ? builtInRuleDocsUrl(ruleId) : undefined;
      if (docsUrl) {
        const review = new vscode.CodeAction(`Review remediation for ${ruleId} (website)`, vscode.CodeActionKind.QuickFix);
        review.command = {
          command: 'vscode.open',
          title: review.title,
          arguments: [vscode.Uri.parse(`${docsUrl}#fix`)],
        };
        review.diagnostics = [diagnostic];
        actions.push(review);
      }
      if (selection) continue;

      // Suppress this occurrence (line-level)
      const suppressLine = new vscode.CodeAction(
        `Suppress ${ruleId} on this line`,
        vscode.CodeActionKind.QuickFix
      );
      suppressLine.command = {
        command: 'sentriflow.suppressOccurrence',
        title: 'Suppress Occurrence',
        arguments: [
          {
            ruleId,
            filePath: vscode.workspace.asRelativePath(document.uri, false),
            lineNumber: diagnostic.range.start.line,
          },
        ],
      };
      suppressLine.diagnostics = [diagnostic];
      actions.push(suppressLine);

      // Suppress in this file (file-level)
      const suppressFile = new vscode.CodeAction(
        `Suppress ${ruleId} in this file`,
        vscode.CodeActionKind.QuickFix
      );
      suppressFile.command = {
        command: 'sentriflow.suppressRuleInFile',
        title: 'Suppress in File',
        arguments: [{ ruleId, filePath: vscode.workspace.asRelativePath(document.uri, false) }],
      };
      suppressFile.diagnostics = [diagnostic];
      actions.push(suppressFile);

      // Disable rule globally (links to existing feature)
      const disableGlobally = new vscode.CodeAction(
        `Disable ${ruleId} globally`,
        vscode.CodeActionKind.QuickFix
      );
      disableGlobally.command = {
        command: 'sentriflow.disableRuleById',
        title: 'Disable Rule Globally',
        arguments: [ruleId],
      };
      disableGlobally.diagnostics = [diagnostic];
      disableGlobally.isPreferred = false; // Not the preferred action
      actions.push(disableGlobally);
    }

    return actions;
  }
}
