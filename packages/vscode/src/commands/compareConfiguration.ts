import { basename } from 'node:path';
import * as vscode from 'vscode';
import { compareFindings, detectVendorWithConfidence, scan, scopeFindings } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { editorForCommand } from '../services/recentEditor';
import { ruleSource } from '../services/ruleManager';
import { resolveExplicitVendor } from '../services/vendorDetection';
import { getState } from '../state/context';
import { MAX_FILE_SIZE } from '../utils/helpers';

function findingLines(label: string, findings: readonly (RuleResult | undefined)[]): string[] {
  return [
    `\n${label} (${findings.length})`,
    ...findings.flatMap((finding) => {
      if (!finding) return [];
      const location = finding.loc ? `line ${finding.loc.startLine + 1}` : 'file';
      return [`  ${location} [${finding.ruleId}] ${finding.level}: ${finding.message}`];
    }),
  ];
}

type ComparisonSide = 'Candidate' | 'Baseline';

interface ComparisonRevision {
  uri: vscode.Uri;
  text: string;
}

interface ComparisonPick extends vscode.QuickPickItem {
  target?: { side: ComparisonSide; line?: number };
  showOutput?: true;
}

function findingPicks(
  label: string,
  findings: readonly (RuleResult | undefined)[],
  side: ComparisonSide,
): ComparisonPick[] {
  const items = findings.flatMap((finding): ComparisonPick[] => {
    if (!finding) return [];
    // An absence can have an anchor unrelated to the missing configuration.
    const line = finding.absent ? undefined : finding.loc?.startLine;
    return [{
      label: `[${finding.ruleId}]`,
      detail: finding.message,
      description: `${side} · ${line === undefined ? 'file' : `line ${line + 1}`} · ${finding.level}`,
      target: { side, line },
    }];
  });
  return items.length > 0
    ? [{ label: `${label} (${items.length})`, kind: vscode.QuickPickItemKind.Separator }, ...items]
    : [];
}

async function openFinding(
  { side, line }: NonNullable<ComparisonPick['target']>,
  revision: ComparisonRevision,
): Promise<void> {
  try {
    const document = await vscode.workspace.openTextDocument(revision.uri);
    if (document.getText().replace(/\r\n/g, '\n') !== revision.text.replace(/\r\n/g, '\n')) {
      void vscode.window.showWarningMessage(
        `SentriFlow: The open ${side.toLowerCase()} differs from the revision analyzed. Check the file and run the comparison again.`,
      );
      return;
    }
    const selection = line === undefined ? undefined : document.lineAt(line).range;
    await vscode.window.showTextDocument(document, { selection });
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not open the configuration for this finding.');
  }
}

/** Compares complete file revisions without replacing the editor's diagnostics. */
export async function cmdCompareConfiguration(): Promise<void> {
  const candidate = editorForCommand()?.document;
  if (candidate?.uri.scheme !== 'file') {
    void vscode.window.showWarningMessage('SentriFlow: Open a saved configuration file to compare it with a baseline.');
    return;
  }
  const candidateText = candidate.getText();
  if (!candidateText.trim() || candidateText.length > MAX_FILE_SIZE) {
    void vscode.window.showWarningMessage('SentriFlow: The current configuration is empty or exceeds the editor scan limit.');
    return;
  }

  const [baseline] = await vscode.window.showOpenDialog({
    canSelectFiles: true,
    canSelectFolders: false,
    canSelectMany: false,
    openLabel: 'Compare with Baseline',
    title: 'SentriFlow: Select the baseline configuration',
  }) ?? [];
  if (!baseline) return;

  try {
    const stat = await vscode.workspace.fs.stat(baseline);
    if (!(stat.type & vscode.FileType.File) || stat.size > MAX_FILE_SIZE * 4) {
      void vscode.window.showWarningMessage('SentriFlow: The baseline must be a file within the editor scan limit.');
      return;
    }
    const baselineText = new TextDecoder().decode(await vscode.workspace.fs.readFile(baseline));
    if (!baselineText.trim() || baselineText.length > MAX_FILE_SIZE) {
      void vscode.window.showWarningMessage('SentriFlow: The baseline is empty or exceeds the editor scan limit.');
      return;
    }

    const state = getState();
    const setting = vscode.workspace.getConfiguration('sentriflow', candidate.uri).get<string>('defaultVendor', 'auto');
    const override = resolveExplicitVendor(state.documentVendorOverrides.get(candidate.uri.toString()), setting);
    const vendor = override?.option ?? detectVendorWithConfidence(candidateText).vendor;
    const baselineVendor = override?.option ?? detectVendorWithConfidence(baselineText).vendor;
    if (!vendor || vendor.id !== baselineVendor?.id) {
      void vscode.window.showWarningMessage('SentriFlow: Choose the same platform for both configurations. Use Select Vendor on the current file and try again.');
      return;
    }

    const options = { vendor, rules: ruleSource(), suppressions: state.suppressionManager.scanOptions(candidate.uri) };
    const before = scan(baselineText, options);
    const after = scan(candidateText, options);
    const beforeReason = before.warnings[0]?.message;
    const afterReason = after.warnings[0]?.message;
    if (beforeReason || afterReason || !before.document || !after.document) {
      const reason = beforeReason ? `Baseline: ${beforeReason}` : afterReason ? `Current configuration: ${afterReason}` : '';
      void vscode.window.showWarningMessage(`SentriFlow: Comparison requires two complete scans.${reason ? ' ' + reason : ''}`);
      return;
    }

    const baselineHasStatements = before.document.firstStatement();
    if (!baselineHasStatements || !after.document.firstStatement()) {
      const input = baselineHasStatements ? 'Current configuration' : 'Baseline';
      void vscode.window.showWarningMessage(`SentriFlow: ${input} contains no parsed configuration statements.`);
      return;
    }

    const left = scopeFindings(before.document, before.results, 'device');
    const right = scopeFindings(after.document, after.results, 'device');
    const delta = compareFindings(left.scoped, right.scoped);
    const introduced = delta.introduced.map((index) => right.findings[index]);
    const resolved = delta.resolved.map((index) => left.findings[index]);
    const summary = `${introduced.length} introduced, ${resolved.length} resolved, ${delta.unchanged.length} unchanged, ${left.unmatched.length + right.unmatched.length} manual review`;
    const files = `${basename(candidate.fileName)} against ${basename(baseline.fsPath)}`;
    const ruleCount = options.rules.forVendor(vendor.id).length;
    const lines = [
      `\nComparison: ${files} (${vendor.name})`,
      summary,
      override?.reason ?? 'Platform auto-detected independently in both revisions.',
      `Both revisions use the same ${ruleCount} active rules.`,
      'Inline directives are evaluated in each revision.',
      options.suppressions.filePath === undefined
        ? 'No workspace suppression file applies to the current configuration.'
        : "Both revisions use workspace suppression entries for the current configuration's path.",
      `Suppressed findings: ${after.suppressed.length} candidate, ${before.suppressed.length} baseline.`,
      ...findingLines('Introduced in current configuration', introduced),
      ...findingLines('Resolved since baseline', resolved),
      ...findingLines('Baseline findings requiring manual comparison', left.unmatched),
      ...findingLines('Current findings requiring manual comparison', right.unmatched),
    ];
    state.outputChannel.appendLine(lines.join('\n'));
    state.outputChannel.show(true);

    const revisions: Record<ComparisonSide, ComparisonRevision> = {
      Candidate: { uri: candidate.uri, text: candidateText },
      Baseline: { uri: baseline, text: baselineText },
    };
    const items: ComparisonPick[] = [
      ...findingPicks('Introduced in current configuration', introduced, 'Candidate'),
      ...findingPicks('Resolved since baseline', resolved, 'Baseline'),
      ...findingPicks('Candidate findings for manual review', right.unmatched, 'Candidate'),
      ...findingPicks('Baseline findings for manual review', left.unmatched, 'Baseline'),
      {
        label: 'Show Comparison Output',
        description: `${vendor.name} · ${ruleCount} active rules`,
        detail: 'Full report and suppression policy',
        showOutput: true,
      },
    ];
    const picked = await vscode.window.showQuickPick(items, {
      title: `SentriFlow: ${summary}`,
      placeHolder: `Review ${files}`,
      matchOnDescription: true,
      matchOnDetail: true,
    });
    if (picked?.target) await openFinding(picked.target, revisions[picked.target.side]);
    else if (picked?.showOutput) state.outputChannel.show(false);
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not read or compare the baseline configuration.');
  }
}
