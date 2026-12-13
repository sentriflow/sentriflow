import * as vscode from 'vscode';
import type { IRule } from '@sentriflow/core';
import { SELECTION_DIAGNOSTIC_SOURCE } from '../services/scanFeedback';
import { ruleIdOf } from '../services/diagnosticCode';
import { frameworkIndex, isBuiltInRule } from '../frameworks/bundled';
import type { FrameworkIndex } from '../frameworks/frameworkIndex';
import { relatedControlsMarkdown } from '../frameworks/frameworkText';

/**
 * Hover provider for SentriFlow diagnostics.
 * Shows category, tags, related controls, description, and remediation when hovering over violations.
 * Handles multiple stacked diagnostics at the same position.
 */
export class SentriFlowHoverProvider implements vscode.HoverProvider {
  constructor(
    private diagnosticCollection: vscode.DiagnosticCollection,
    private getRuleById: (id: string) => IRule | undefined,
    private frameworks: FrameworkIndex = frameworkIndex
  ) {}

  provideHover(
    document: vscode.TextDocument,
    position: vscode.Position,
    _token: vscode.CancellationToken
  ): vscode.Hover | undefined {
    // Find ALL diagnostics at this position (not just the first one)
    const allDiagnostics = this.diagnosticCollection.get(document.uri) ?? [];
    const diagnosticsAtPosition = allDiagnostics.filter((d) => d.range.contains(position));

    if (diagnosticsAtPosition.length === 0) {
      return undefined;
    }

    // Build markdown content for all diagnostics
    const markdown = new vscode.MarkdownString();
    markdown.isTrusted = { enabledCommands: ['sentriflow.suppressOccurrence', 'sentriflow.suppressRuleInFile'] };
    markdown.supportThemeIcons = true;

    // Track the union range of all diagnostics
    // Safe access since we checked length > 0 above
    const firstDiagnostic = diagnosticsAtPosition[0]!;
    let unionRange = firstDiagnostic.range;

    for (let i = 0; i < diagnosticsAtPosition.length; i++) {
      const diagnostic = diagnosticsAtPosition[i]!;
      const ruleId = ruleIdOf(diagnostic.code);

      // Update union range
      unionRange = unionRange.union(diagnostic.range);

      if (!ruleId) {
        continue;
      }

      const rule = this.getRuleById(ruleId);
      if (!rule) {
        continue;
      }

      // Add separator between multiple diagnostics
      if (i > 0) {
        markdown.appendMarkdown('\n\n---\n\n');
      }

      // Title with severity icon
      const severityIcon = this.getSeverityIcon(diagnostic.severity);
      markdown.appendMarkdown(`## ${severityIcon} ${rule.id}\n\n`);

      if (rule.metadata.remediation) {
        markdown.appendMarkdown(`**Remediation:** ${rule.metadata.remediation}\n\n`);
      }

      // Category
      const category = this.formatCategory(rule);
      markdown.appendMarkdown(`**Category:** \`${category}\`\n\n`);

      // Tags
      if (rule.metadata.tags && rule.metadata.tags.length > 0) {
        markdown.appendMarkdown(`**Tags:**\n`);
        for (const tag of rule.metadata.tags) {
          const text = tag.text ? ` *(${tag.text})*` : '';
          const score = tag.score !== undefined ? ` [${tag.score}/10]` : '';
          markdown.appendMarkdown(`- \`${tag.type}\`: **${tag.label}**${text}${score}\n`);
        }
        markdown.appendMarkdown('\n');
      }

      // Related controls (decision 0022: related, never an assessment), for
      // built-in rules only: a custom rule that
      // reuses a mapped id was never checked against the frameworks
      const related = isBuiltInRule(rule) ? relatedControlsMarkdown(this.frameworks.controlsForRule(rule.id)) : undefined;
      if (related !== undefined) {
        markdown.appendMarkdown(`${related}\n`);
      }

      // Description
      if (rule.metadata.description) {
        markdown.appendMarkdown(`${rule.metadata.description}\n\n`);
      }

      // Owner info
      if (rule.metadata.obu || rule.metadata.owner) {
        markdown.appendMarkdown(`\n*OBU: ${rule.metadata.obu}*`);
        if (rule.metadata.owner) {
          markdown.appendMarkdown(` | *Owner: ${rule.metadata.owner}*`);
        }
      }

      if (diagnostic.source === SELECTION_DIAGNOSTIC_SOURCE) continue;

      // Suppression actions
      const lineNumber = diagnostic.range.start.line;
      const filePath = vscode.workspace.asRelativePath(document.uri, false);
      const suppressArgs = encodeURIComponent(
        JSON.stringify({ ruleId, filePath, lineNumber })
      );
      const suppressFileArgs = encodeURIComponent(JSON.stringify({ ruleId, filePath }));

      markdown.appendMarkdown('\n\n---\n');
      markdown.appendMarkdown(
        `[$(circle-slash) Suppress this occurrence](command:sentriflow.suppressOccurrence?${suppressArgs}) · `
      );
      markdown.appendMarkdown(
        `[$(file-code) Suppress in file](command:sentriflow.suppressRuleInFile?${suppressFileArgs})`
      );
    }

    return new vscode.Hover(markdown, unionRange);
  }

  private formatCategory(rule: IRule): string {
    if (!rule.category) return 'general';
    return Array.isArray(rule.category) ? rule.category.join(', ') : rule.category;
  }

  private getSeverityIcon(severity: vscode.DiagnosticSeverity | undefined): string {
    switch (severity) {
      case vscode.DiagnosticSeverity.Error:
        return '🔴';
      case vscode.DiagnosticSeverity.Warning:
        return '🟡';
      case vscode.DiagnosticSeverity.Information:
        return '🔵';
      case vscode.DiagnosticSeverity.Hint:
        return '💡';
      default:
        return '⚪';
    }
  }
}
