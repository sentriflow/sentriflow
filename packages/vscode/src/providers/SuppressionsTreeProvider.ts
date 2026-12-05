/**
 * Suppressions Tree Provider
 *
 * TreeDataProvider for displaying and managing diagnostic suppressions.
 * Shows a hierarchical view: File → Suppression items
 */

import * as vscode from 'vscode';
import type { Suppression, SuppressionManager } from '../services/suppressionManager';
import { ALL_RULES, suppressionLabel } from '../services/suppressionHelpers';

// ============================================================================
// Tree Item Class
// ============================================================================

/**
 * Tree item for suppressions display.
 */
class SuppressionTreeItem extends vscode.TreeItem {
  public readonly children?: SuppressionTreeItem[];

  constructor(
    itemId: string,
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    contextValue: string,
    description?: string,
    icon?: vscode.ThemeIcon,
    children?: SuppressionTreeItem[],
    command?: vscode.Command,
    public readonly suppression?: Suppression,
    public readonly filePath?: string
  ) {
    super(label, collapsibleState);
    this.id = itemId;
    this.description = description;
    this.iconPath = icon;
    this.contextValue = contextValue;
    this.children = children;
    if (command) {
      this.command = command;
    }
  }
}

// ============================================================================
// Tree Provider Class
// ============================================================================

/**
 * Provides tree data for suppressions display.
 *
 * Structure:
 * - File nodes (collapsible) with context "suppressionFile"
 *   - Suppression items (leaf) with context "suppression"
 */
export class SuppressionsTreeProvider
  implements vscode.TreeDataProvider<SuppressionTreeItem>, vscode.Disposable
{
  private _onDidChangeTreeData = new vscode.EventEmitter<SuppressionTreeItem | undefined>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private _suppressionManager: SuppressionManager | undefined;
  private _managerSubscription: vscode.Disposable | undefined;

  /**
   * Set the suppression manager and subscribe to changes.
   */
  setSuppressionManager(manager: SuppressionManager): void {
    // Dispose existing subscription to prevent memory leaks
    this._managerSubscription?.dispose();

    this._suppressionManager = manager;
    this._managerSubscription = manager.onDidChange(() => this.refresh());
  }

  /**
   * Dispose of resources.
   */
  dispose(): void {
    this._managerSubscription?.dispose();
    this._onDidChangeTreeData.dispose();
  }

  /**
   * Refresh the tree view.
   */
  refresh(): void {
    this._onDidChangeTreeData.fire(undefined);
  }

  getTreeItem(element: SuppressionTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: SuppressionTreeItem): SuppressionTreeItem[] {
    if (!this._suppressionManager) {
      return [];
    }

    // If element provided, return its children
    if (element) {
      return element.children || [];
    }

    // Root level - group by file
    const allSuppressions = this._suppressionManager.getAllSuppressions();

    if (allSuppressions.size === 0) {
      return [
        new SuppressionTreeItem(
          'no-suppressions',
          'No Suppressions',
          vscode.TreeItemCollapsibleState.None,
          'no-suppressions',
          'All diagnostics visible',
          new vscode.ThemeIcon('check', new vscode.ThemeColor('testing.iconPassed'))
        ),
      ];
    }

    const items: SuppressionTreeItem[] = [];

    // Sort files alphabetically
    const sortedFiles = Array.from(allSuppressions.keys()).sort();

    for (const filePath of sortedFiles) {
      const suppressions = allSuppressions.get(filePath) || [];

      // Create child items for each suppression
      const children = suppressions.map((s, index) =>
        this.createSuppressionItem(s, filePath, index)
      );

      // The file name; a pattern (folder/**, **) in full, so folders stay apart
      const fileName = /[*?]/.test(filePath) ? filePath : filePath.split('/').pop() || filePath;

      // File node
      items.push(
        new SuppressionTreeItem(
          `file-${filePath}`,
          fileName,
          vscode.TreeItemCollapsibleState.Expanded,
          'suppressionFile',
          `${suppressions.length}`,
          new vscode.ThemeIcon('file'),
          children,
          undefined,
          undefined,
          filePath
        )
      );
    }

    return items;
  }

  /**
   * Create a tree item for a single suppression.
   */
  private createSuppressionItem(
    suppression: Suppression,
    filePath: string,
    index: number
  ): SuppressionTreeItem {
    const tooltip = new vscode.MarkdownString();
    tooltip.appendMarkdown(
      suppression.ruleId.trim() === ALL_RULES
        ? '**Rule:** all rules (`*`)\n\n'
        : `**Rule:** \`${suppression.ruleId}\`\n\n`
    );

    const { entry } = suppression;
    const isFileWide = entry.match === undefined && entry.line === undefined;
    let description = isFileWide
      ? 'entire file'
      : entry.match !== undefined
        ? entry.match
        : `line ${entry.line}`;
    if (suppression.expired) description = `(expired) ${description}`;
    const key = `${entry.match ?? ''}:${entry.line ?? ''}`;
    tooltip.appendMarkdown(`**Scope:** ${isFileWide ? 'File' : 'Line'}\n\n`);
    if (entry.match !== undefined) tooltip.appendMarkdown(`**Match:** \`${entry.match}\`\n\n`);
    if (entry.line !== undefined) tooltip.appendMarkdown(`**Line:** ${entry.line}\n\n`);
    tooltip.appendMarkdown(`**Reason:** ${escapeMarkdown(entry.reason)}\n\n`);
    if (entry.author) tooltip.appendMarkdown(`**Author:** ${escapeMarkdown(entry.author)}\n\n`);
    if (entry.created) tooltip.appendMarkdown(`**Added:** ${entry.created}\n\n`);
    if (entry.expires) {
      tooltip.appendMarkdown(
        `**Expires:** ${entry.expires}${suppression.expired ? ' (expired, no longer applied)' : ''}\n\n`
      );
    }
    tooltip.appendMarkdown(`**Stored in:** \`${suppression.suppressionFile}\``);

    const icon = isFileWide
      ? new vscode.ThemeIcon('file-code', new vscode.ThemeColor('foreground'))
      : new vscode.ThemeIcon('circle-slash', new vscode.ThemeColor('foreground'));

    const item = new SuppressionTreeItem(
      `suppression-${suppression.source}-${filePath}-${index}-${suppression.ruleId}-${key}`,
      suppressionLabel(suppression.ruleId, filePath),
      vscode.TreeItemCollapsibleState.None,
      'suppression',
      description,
      icon,
      undefined,
      undefined,
      suppression
    );

    item.tooltip = tooltip;

    return item;
  }
}

/** Escapes Markdown control characters in user-provided text. */
function escapeMarkdown(text: string): string {
  return text.replace(/[\\`*_{}[\]()#+\-.!|<>]/g, '\\$&');
}
