/**
 * Rules Commands
 *
 * Commands for managing rules via tree view and command palette.
 * Includes toggle, filter, and detail viewing operations.
 */

import * as vscode from 'vscode';
import * as path from 'path';
import { getAvailableVendorInfo, getVendor, detectVendorWithConfidence } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { RuleTreeItem } from '../providers/RulesTreeProvider';
import { getState } from '../state/context';
import {
  getDisabledRulesSet,
  readDisableSources,
  settingsTarget,
  toggleRule as toggleRuleService,
} from '../services/ruleManager';
import { FRAMEWORK_FILTER_ALL, resolveFrameworkFilter } from '../frameworks/frameworkIndex';
import {
  NO_FRAMEWORK_MAPPINGS_MESSAGE,
  filterAppliedMessage,
  frameworkFilterOptions,
} from '../frameworks/frameworkText';
import { CUSTOM_RULES_PACK, packRuleVendors, ruleVendors } from '../services/ruleState';
import type { RuleState } from '../services/ruleState';
import { disableNode, enableNode, packNodeState } from './ruleToggles';
import { scheduleScan } from '../services/scanner';
import { documentForCommand, isUri } from '../services/recentEditor';
import { scanAndAnnounce } from './scanning';
import { NO_EDITOR_TEXT } from '../services/scanFeedback';
import { updateVendorStatusBar } from '../ui/statusBar';
import { saveDocumentVendorOverrides } from '../extension';
import { formatSelectors, getUniqueCategoriesFromRules } from '../utils/helpers';
import { DEFAULT_PACK_NAME } from './packs';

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
// TreeView Command Handlers
// ============================================================================

/** Words for a state in messages and in the details view. */
const STATE_LABELS: Record<RuleState, string> = {
  enabled: 'Enabled',
  disabled: 'DISABLED',
  partial: 'Partly disabled',
};

/**
 * Disable a tree item (pack, vendor, category, framework, control or rule);
 * see `disableNode`.
 */
export async function cmdDisableTreeItem(item: RuleTreeItem): Promise<void> {
  if (!item) return;
  await disableNode(item);
}

/**
 * Enable a tree item (pack, vendor, category, framework, control or rule);
 * see `enableNode`.
 */
export async function cmdEnableTreeItem(item: RuleTreeItem): Promise<void> {
  if (!item) return;
  await enableNode(item);
}

/**
 * Copy rule ID to clipboard
 */
export async function cmdCopyRuleId(item: RuleTreeItem): Promise<void> {
  if (!item || !item.rule) return;
  await vscode.env.clipboard.writeText(item.rule.id);
  vscode.window.showInformationMessage(
    `SentriFlow: Copied '${item.rule.id}' to clipboard`
  );
}

/**
 * View details for a tree item in the output channel
 */
export async function cmdViewRuleDetails(item: RuleTreeItem): Promise<void> {
  if (!item) return;

  const state = getState();
  state.outputChannel.show(true);
  state.outputChannel.appendLine(`\n${'='.repeat(60)}`);

  switch (item.itemType) {
    case 'pack': {
      const pack =
        item.packName === DEFAULT_PACK_NAME
          ? state.defaultPack
          : state.registeredPacks.get(item.packName!);
      if (pack) {
        state.outputChannel.appendLine(`Pack: ${pack.name}`);
        state.outputChannel.appendLine(`${'='.repeat(60)}`);
        state.outputChannel.appendLine(`Publisher:   ${pack.publisher}`);
        state.outputChannel.appendLine(`Version:     ${pack.version}`);
        state.outputChannel.appendLine(`Description: ${pack.description}`);
        state.outputChannel.appendLine(`Priority:    ${pack.priority}`);
        state.outputChannel.appendLine(
          `Rules:       ${
            item.packName === DEFAULT_PACK_NAME
              ? allRules.length
              : pack.rules.length
          }`
        );
        state.outputChannel.appendLine(
          `Status:      ${STATE_LABELS[item.state]}`
        );
      }
      break;
    }

    case 'vendor': {
      state.outputChannel.appendLine(`Vendor: ${item.vendorId}`);
      state.outputChannel.appendLine(`${'='.repeat(60)}`);
      state.outputChannel.appendLine(`Pack:   ${item.packName}`);
      state.outputChannel.appendLine(
        `Status: ${STATE_LABELS[item.state]}`
      );
      break;
    }

    case 'category': {
      state.outputChannel.appendLine(`Category: ${item.categoryId}`);
      state.outputChannel.appendLine(`${'='.repeat(60)}`);
      state.outputChannel.appendLine(`Pack:     ${item.packName}`);
      state.outputChannel.appendLine(
        `Status:   ${STATE_LABELS[item.state]}`
      );
      break;
    }

    case 'rule': {
      const rule = item.rule!;
      state.outputChannel.appendLine(`Rule: ${rule.id}`);
      state.outputChannel.appendLine(`${'='.repeat(60)}`);
      state.outputChannel.appendLine(`Level:       ${rule.metadata.level}`);
      state.outputChannel.appendLine(`Vendor:      ${rule.vendor ?? 'common'}`);
      state.outputChannel.appendLine(`Selector:    ${formatSelectors(rule)}`);
      state.outputChannel.appendLine(
        `Status:      ${STATE_LABELS[item.state]}`
      );
      if (rule.metadata.description) {
        state.outputChannel.appendLine(`Description: ${rule.metadata.description}`);
      }
      if (rule.metadata.remediation) {
        state.outputChannel.appendLine(`Remediation: ${rule.metadata.remediation}`);
      }
      if (rule.metadata.obu) {
        state.outputChannel.appendLine(`OBU:         ${rule.metadata.obu}`);
      }
      if (rule.metadata.owner) {
        state.outputChannel.appendLine(`Owner:       ${rule.metadata.owner}`);
      }
      if (rule.metadata.security) {
        const sec = rule.metadata.security;
        if (sec.cwe?.length) {
          state.outputChannel.appendLine(`CWE:         ${sec.cwe.join(', ')}`);
        }
        if (sec.cvssScore !== undefined) {
          state.outputChannel.appendLine(`CVSS Score:  ${sec.cvssScore}`);
        }
      }
      if (rule.metadata.tags?.length) {
        state.outputChannel.appendLine(
          `Tags:        ${rule.metadata.tags.map((t) => t.label).join(', ')}`
        );
      }
      break;
    }
  }

  state.outputChannel.appendLine('');
}

// ============================================================================
// Direct Command Handlers (Command Palette)
// ============================================================================

/**
 * Toggle a pack via command palette
 */
export async function cmdTogglePack(): Promise<void> {
  const state = getState();

  interface PackPickItem extends vscode.QuickPickItem {
    packName: string;
    packState: RuleState;
  }

  const ICONS: Record<RuleState, string> = {
    enabled: '$(check)',
    partial: '$(circle-large-outline)',
    disabled: '$(circle-slash)',
  };
  const DESCRIPTIONS: Record<RuleState, string> = {
    enabled: 'Enabled',
    partial: 'Partly disabled',
    disabled: 'Disabled',
  };

  // The same packs and states as the Rules view's pack nodes
  const packNames = [DEFAULT_PACK_NAME, ...state.registeredPacks.keys()];
  if (state.rulesTreeProvider.getPackRules(CUSTOM_RULES_PACK).length > 0) {
    packNames.push(CUSTOM_RULES_PACK);
  }
  const items: PackPickItem[] = packNames.map((name) => {
    const packState = packNodeState(name);
    const pack = state.registeredPacks.get(name);
    return {
      label: `${ICONS[packState]} ${name}`,
      description: DESCRIPTIONS[packState],
      detail: `${state.rulesTreeProvider.getPackRules(name).length} rules${pack ? ` | ${pack.publisher}` : ''}`,
      packName: name,
      packState,
    };
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select a pack to toggle',
    title: 'SentriFlow: Toggle Pack',
  });

  if (!selected) return;

  // A disabled pack is enabled; an enabled or partly disabled pack is
  // turned off (its own switch), so toggling twice is a round trip
  if (selected.packState === 'disabled') {
    await enableNode({ itemType: 'pack', packName: selected.packName });
  } else {
    await disableNode({ itemType: 'pack', packName: selected.packName });
  }
}

/**
 * Toggle a vendor via command palette
 */
export async function cmdToggleVendor(): Promise<void> {
  const state = getState();

  interface VendorPickItem extends vscode.QuickPickItem {
    packName: string;
    vendorId: string;
    isEnabled: boolean;
  }

  const sources = readDisableSources();
  const overrides = sources.packOverrides;

  const items: VendorPickItem[] = [];

  // Collect vendors from default pack (those whose scans run its rules)
  const defaultVendors = new Set<string>();
  for (const rule of allRules) {
    packRuleVendors(rule, DEFAULT_PACK_NAME, DEFAULT_PACK_NAME, sources).forEach((v) => defaultVendors.add(v));
  }

  const defaultDisabled = new Set(
    overrides[DEFAULT_PACK_NAME]?.disabledVendors ?? []
  );
  for (const vendor of Array.from(defaultVendors).sort()) {
    const isEnabled = !defaultDisabled.has(vendor);
    items.push({
      label: `${isEnabled ? '$(check)' : '$(circle-slash)'} ${vendor}`,
      description: `${DEFAULT_PACK_NAME}`,
      packName: DEFAULT_PACK_NAME,
      vendorId: vendor,
      isEnabled,
    });
  }

  // Collect vendors from external packs
  for (const [packName, pack] of state.registeredPacks) {
    const packVendors = new Set<string>();
    for (const rule of pack.rules) {
      ruleVendors(rule).forEach((v) => packVendors.add(v));
    }

    const packDisabled = new Set(overrides[packName]?.disabledVendors ?? []);
    for (const vendor of Array.from(packVendors).sort()) {
      const isEnabled = !packDisabled.has(vendor);
      items.push({
        label: `${isEnabled ? '$(check)' : '$(circle-slash)'} ${vendor}`,
        description: packName,
        packName,
        vendorId: vendor,
        isEnabled,
      });
    }
  }

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select a vendor to toggle',
    title: 'SentriFlow: Toggle Vendor',
    matchOnDescription: true,
  });

  if (!selected) return;

  const item = new RuleTreeItem(
    selected.vendorId,
    vscode.TreeItemCollapsibleState.None,
    'vendor',
    selected.packName,
    selected.vendorId,
    undefined,
    undefined,
    selected.isEnabled
  );

  if (selected.isEnabled) {
    await cmdDisableTreeItem(item);
  } else {
    await cmdEnableTreeItem(item);
  }
}

/**
 * Disable a rule via command palette with fuzzy search
 */
export async function cmdDisableRuleById(): Promise<void> {
  const disabledRules = getDisabledRulesSet();

  interface RulePickItem extends vscode.QuickPickItem {
    ruleId: string;
  }

  const items: RulePickItem[] = allRules
    .filter((r) => !disabledRules.has(r.id))
    .map((r) => ({
      label: `$(${r.metadata.level}) ${r.id}`,
      description: r.vendor
        ? Array.isArray(r.vendor)
          ? r.vendor.join(', ')
          : r.vendor
        : 'common',
      detail: r.metadata.remediation ?? r.metadata.description,
      ruleId: r.id,
    }));

  if (items.length === 0) {
    vscode.window.showInformationMessage(
      'SentriFlow: All rules are already disabled'
    );
    return;
  }

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Type to search rules to disable...',
    title: 'SentriFlow: Disable Rule',
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) return;

  await toggleRuleService(selected.ruleId, false);
}

/**
 * Enable a disabled rule via command palette
 */
export async function cmdEnableRuleById(): Promise<void> {
  const disabledRules = Array.from(getDisabledRulesSet());

  if (disabledRules.length === 0) {
    vscode.window.showInformationMessage('SentriFlow: No rules are disabled');
    return;
  }

  interface RulePickItem extends vscode.QuickPickItem {
    ruleId: string;
  }

  const items: RulePickItem[] = disabledRules.map((id) => {
    const rule = allRules.find((r) => r.id === id);
    return {
      label: `$(circle-slash) ${id}`,
      description: rule?.vendor
        ? Array.isArray(rule.vendor)
          ? rule.vendor.join(', ')
          : rule.vendor
        : 'common',
      detail:
        rule?.metadata.remediation ??
        rule?.metadata.description ??
        'Currently disabled',
      ruleId: id,
    };
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select a rule to enable',
    title: 'SentriFlow: Enable Disabled Rule',
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) return;

  await toggleRuleService(selected.ruleId, true);
}

/**
 * Show all disabled items in the output channel
 */
export async function cmdShowDisabled(): Promise<void> {
  const state = getState();
  const config = vscode.workspace.getConfiguration('sentriflow');
  const enableDefaultRules = config.get<boolean>('enableDefaultRules', true);
  const blockedPacks = config.get<string[]>('blockedPacks', []);
  const overrides = readDisableSources().packOverrides;
  const disabledRules = Array.from(getDisabledRulesSet());

  state.outputChannel.show(true);
  state.outputChannel.appendLine(`\n${'='.repeat(60)}`);
  state.outputChannel.appendLine('SentriFlow: Disabled Items Summary');
  state.outputChannel.appendLine(`${'='.repeat(60)}`);

  // Packs
  state.outputChannel.appendLine('\n--- Disabled Packs ---');
  if (!enableDefaultRules) {
    state.outputChannel.appendLine(
      `  - ${DEFAULT_PACK_NAME} (default rules disabled)`
    );
  }
  for (const pack of blockedPacks) {
    state.outputChannel.appendLine(`  - ${pack}`);
  }
  if (enableDefaultRules && blockedPacks.length === 0) {
    state.outputChannel.appendLine('  (none)');
  }

  // Vendors
  state.outputChannel.appendLine('\n--- Disabled Vendors ---');
  let hasDisabledVendors = false;
  for (const [packName, packOverride] of Object.entries(overrides)) {
    if (
      packOverride.disabledVendors &&
      packOverride.disabledVendors.length > 0
    ) {
      for (const vendor of packOverride.disabledVendors) {
        state.outputChannel.appendLine(`  - ${vendor} (in ${packName})`);
        hasDisabledVendors = true;
      }
    }
  }
  if (!hasDisabledVendors) {
    state.outputChannel.appendLine('  (none)');
  }

  // Categories
  state.outputChannel.appendLine('\n--- Disabled Categories ---');
  let hasDisabledCategories = false;
  for (const [packName, packOverride] of Object.entries(overrides)) {
    for (const category of packOverride.disabledCategories ?? []) {
      state.outputChannel.appendLine(`  - ${category} (in ${packName})`);
      hasDisabledCategories = true;
    }
  }
  if (!hasDisabledCategories) {
    state.outputChannel.appendLine('  (none)');
  }

  // Rules
  state.outputChannel.appendLine('\n--- Disabled Rules ---');
  if (disabledRules.length > 0) {
    for (const ruleId of disabledRules.sort()) {
      state.outputChannel.appendLine(`  - ${ruleId}`);
    }
  } else {
    state.outputChannel.appendLine('  (none)');
  }

  const totalDisabled =
    (enableDefaultRules ? 0 : 1) +
    blockedPacks.length +
    Object.values(overrides).reduce(
      (sum, o) =>
        sum + (o.disabledVendors?.length ?? 0) + (o.disabledCategories?.length ?? 0),
      0
    ) +
    disabledRules.length;

  state.outputChannel.appendLine(`\nTotal disabled items: ${totalDisabled}`);
  state.outputChannel.appendLine('');
}

/**
 * Filter tags by type via quick pick
 */
export async function cmdFilterTagType(): Promise<void> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const current = config.get<string>('tagTypeFilter', 'all');

  interface TypePickItem extends vscode.QuickPickItem {
    value: string;
  }

  const items: TypePickItem[] = [
    {
      label: 'All Types',
      description: 'Show all tags regardless of type',
      value: 'all',
    },
    {
      label: 'Security',
      description: 'Show only security-related tags',
      value: 'security',
    },
    {
      label: 'Operational',
      description: 'Show only operational tags',
      value: 'operational',
    },
    {
      label: 'Compliance',
      description: 'Show only compliance-related tags',
      value: 'compliance',
    },
    {
      label: 'General',
      description: 'Show only general tags',
      value: 'general',
    },
  ];

  // Mark current selection
  for (const item of items) {
    if (item.value === current) {
      item.label = `$(check) ${item.label}`;
    }
  }

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select tag type to filter',
    title: 'SentriFlow: Filter Tags by Type',
  });

  if (selected) {
    // Workspace settings when a folder is open, user settings otherwise
    await config.update('tagTypeFilter', selected.value, settingsTarget());
    vscode.window.showInformationMessage(
      `SentriFlow: Tag filter set to "${selected.value}"`
    );
  }
}

/**
 * Filter the Rules view by framework via quick pick: All rules, or one
 * bundled framework. Stored in `sentriflow.frameworkFilter`; it changes what
 * the Rules view shows, never what a scan runs.
 */
export async function cmdFilterByFramework(): Promise<void> {
  const provider = getState().rulesTreeProvider;
  const index = provider.frameworks;
  if (index.frameworks.length === 0) {
    vscode.window.showInformationMessage(NO_FRAMEWORK_MAPPINGS_MESSAGE);
    return;
  }

  const current = provider.currentFilter();
  // A value naming no bundled framework marks no choice
  const currentValue =
    current.kind === 'framework' ? current.framework.slug : current.kind === 'all' ? FRAMEWORK_FILTER_ALL : undefined;

  interface FilterPickItem extends vscode.QuickPickItem {
    value: string;
  }
  const items: FilterPickItem[] = frameworkFilterOptions(index).map((option) => ({
    label: option.value === currentValue ? `$(check) ${option.label}` : option.label,
    detail: option.detail,
    value: option.value,
  }));

  const selected = await vscode.window.showQuickPick(items, {
    title: 'SentriFlow: Filter Rules by Framework',
    placeHolder: 'Show the rules related to one framework',
  });
  if (!selected) return;

  const config = vscode.workspace.getConfiguration('sentriflow');
  // Workspace settings when a folder is open, user settings otherwise
  await config.update('frameworkFilter', selected.value, settingsTarget());
  vscode.window.showInformationMessage(filterAppliedMessage(resolveFrameworkFilter(selected.value, index)));
}

/**
 * Filter diagnostics by category via quick pick
 */
export async function cmdFilterByCategory(): Promise<void> {
  const state = getState();
  const categories = getUniqueCategoriesFromRules(state.currentRuleMap.values());

  interface CategoryPickItem extends vscode.QuickPickItem {
    value: string | undefined;
  }

  const items: CategoryPickItem[] = [
    {
      label:
        state.categoryFilter === undefined
          ? '$(check) All Categories'
          : 'All Categories',
      description: 'Show diagnostics from all categories',
      value: undefined,
    },
    ...categories.map((cat) => ({
      label: state.categoryFilter === cat ? `$(check) ${cat}` : cat,
      description: `Filter to "${cat}" category only`,
      value: cat,
    })),
  ];

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select category to filter diagnostics',
    title: 'SentriFlow: Filter Diagnostics by Category',
  });

  if (selected !== undefined) {
    state.categoryFilter = selected.value;

    // Re-scan active editor to apply filter
    if (vscode.window.activeTextEditor) {
      scheduleScan(vscode.window.activeTextEditor.document, 0);
    }

    const filterMsg = state.categoryFilter
      ? `"${state.categoryFilter}"`
      : 'all categories';
    vscode.window.showInformationMessage(
      `SentriFlow: Showing diagnostics from ${filterMsg}`
    );
  }
}

/**
 * Select vendor for current document via command palette.
 * Sets a per-document override that persists for this file, then scans the
 * file and says what the scan found, like Scan Configuration.
 *
 * @param target - the file's URI when a notification or quick fix names it;
 *   otherwise (palette, status bar, walkthrough) the file of the current editor
 */
export async function cmdSelectVendor(target?: unknown): Promise<void> {
  const document = documentForCommand(target);
  if (!document) {
    if (isUri(target)) {
      // A notification or quick fix named a file that has been closed since:
      // say so rather than act on another file
      vscode.window.showWarningMessage(`SentriFlow: ${path.basename(target.fsPath)} is no longer open.`);
    } else {
      vscode.window.showWarningMessage(NO_EDITOR_TEXT);
    }
    return;
  }

  const state = getState();
  const uri = document.uri.toString();

  // Get current override for this document (if any)
  const currentOverride = state.documentVendorOverrides.get(uri);

  interface VendorPickItem extends vscode.QuickPickItem {
    vendorId: string;
  }

  const items: VendorPickItem[] = [
    {
      label: !currentOverride ? '$(check) $(search) Auto-detect' : '$(search) Auto-detect',
      description: 'Automatically detect vendor from configuration content',
      vendorId: 'auto',
    },
  ];

  // Add all available vendors
  const vendors = getAvailableVendorInfo();
  for (const vendor of vendors) {
    const isSelected = currentOverride === vendor.id;
    items.push({
      label: isSelected ? `$(check) ${vendor.name}` : vendor.name,
      description: vendor.id,
      vendorId: vendor.id,
    });
  }

  // Show QuickPick
  const fileName = path.basename(document.fileName);
  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: `Select vendor for ${fileName}`,
    title: 'SentriFlow: Select Vendor for This File',
  });

  if (selected) {
    if (selected.vendorId === 'auto') {
      // Remove override - use auto-detect
      state.documentVendorOverrides.delete(uri);
      log(`Vendor override removed for ${fileName} - using auto-detect`);
    } else {
      // Set per-document override
      state.documentVendorOverrides.set(uri, selected.vendorId);
      log(`Vendor override set for ${fileName}: ${selected.vendorId}`);
    }

    // Persist to workspace state
    await saveDocumentVendorOverrides();

    // Clear parser cache for this document to force re-parse with new vendor
    state.incrementalParser.invalidate(uri);

    // Update current vendor immediately for status bar
    if (selected.vendorId === 'auto') {
      const text = document.getText();
      state.currentVendor = detectVendorWithConfidence(text).vendor;
    } else {
      state.currentVendor = getVendor(selected.vendorId);
    }

    // Update status bar immediately
    updateVendorStatusBar();

    // Re-scan document with forced re-parse, and say what it found
    await scanAndAnnounce(document);
  }
}
