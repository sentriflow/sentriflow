/**
 * Pack Management Commands
 *
 * Commands for viewing and managing rule packs.
 * Includes pack viewer, vendor management, and rule browsing.
 */

import * as vscode from 'vscode';
import type { IRule, RulePack } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { getState } from '../state/context';
import {
  enableRulesInPack,
  readDisableSources,
  settingsTarget,
  updatePackOverride,
  updateRuleIds,
} from '../services/ruleManager';
import { ruleState, ruleVendors } from '../services/ruleState';
import type { RuleState } from '../services/ruleState';
import { rescanActiveEditor } from '../services/scanner';
import {
  formatPackDetails,
  formatSelectors,
  getPackVendorCoverage,
} from '../utils/helpers';

// ============================================================================
// Constants
// ============================================================================

export const DEFAULT_PACK_NAME = 'sf-default';

/** Quick pick icon and description suffix for a rule's state. */
const STATUS_ICONS: Record<RuleState, string> = {
  enabled: '$(check)',
  disabled: '$(circle-slash)',
  partial: '$(circle-large-outline)',
};
const STATUS_SUFFIX: Record<RuleState, string> = {
  enabled: '',
  disabled: ' (disabled)',
  partial: ' (partly disabled)',
};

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
// Pack Management Commands
// ============================================================================

/**
 * Command: Show all rule packs
 */
export async function cmdShowRulePacks(): Promise<void> {
  const state = getState();

  interface PackPickItem extends vscode.QuickPickItem {
    packName: string;
    action: 'showAll' | 'selectPack';
  }

  const items: PackPickItem[] = [];

  // Add "Show All Details" option first
  items.push({
    label: '$(info) Show All Details',
    description: 'Dump all pack information to output channel',
    packName: '',
    action: 'showAll',
  });

  // Add separator
  items.push({
    label: '',
    kind: vscode.QuickPickItemKind.Separator,
    packName: '',
    action: 'selectPack',
  });

  // Add default pack
  items.push({
    label: `$(package) ${DEFAULT_PACK_NAME}`,
    description: `${allRules.length} rules | Priority: 0`,
    detail: `Built-in rules | Vendors: all`,
    packName: DEFAULT_PACK_NAME,
    action: 'selectPack',
  });

  // Add registered packs
  for (const [name, pack] of state.registeredPacks) {
    const vendors = getPackVendorCoverage(pack);
    const vendorSummary =
      vendors.length > 3
        ? `${vendors.slice(0, 3).join(', ')}... (+${vendors.length - 3})`
        : vendors.join(', ');

    items.push({
      label: `$(package) ${name}`,
      description: `${pack.rules.length} rules | Priority: ${pack.priority}`,
      detail: `${pack.publisher} | v${pack.version} | Vendors: ${vendorSummary}${
        pack.disables?.all ? ' | Disables defaults' : ''
      }`,
      packName: name,
      action: 'selectPack',
    });
  }

  // Show message if no external packs registered
  if (state.registeredPacks.size === 0) {
    items.push({
      label: '$(warning) No external packs registered',
      description: 'Install rule pack extensions to add more rules',
      packName: '',
      action: 'selectPack',
    });
  }

  // Show QuickPick
  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select a pack to manage',
    title: 'SENTRIFLOW: Rule Packs',
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) return;

  if (selected.action === 'showAll') {
    state.outputChannel.show(true);
    state.outputChannel.appendLine(`\n${'#'.repeat(60)}`);
    state.outputChannel.appendLine(
      `SENTRIFLOW Rule Packs - ${new Date().toISOString()}`
    );
    state.outputChannel.appendLine(`${'#'.repeat(60)}`);
    state.outputChannel.appendLine(
      `\nTotal Packs: ${state.registeredPacks.size + 1} (1 default + ${
        state.registeredPacks.size
      } external)`
    );
    state.outputChannel.appendLine(formatPackDetails(state.defaultPack, allRules));
    for (const pack of state.registeredPacks.values()) {
      state.outputChannel.appendLine(formatPackDetails(pack, pack.rules));
    }
    state.outputChannel.appendLine(`\n${'='.repeat(60)}\n`);
    return;
  }

  if (!selected.packName) return;

  // Show pack action menu
  await showPackActions(selected.packName);
}

/**
 * Show action menu for a specific pack
 */
async function showPackActions(packName: string): Promise<void> {
  const state = getState();
  const isDefault = packName === DEFAULT_PACK_NAME;
  const pack = isDefault ? state.defaultPack : state.registeredPacks.get(packName);
  if (!pack) return;

  // Check current disabled state
  const config = vscode.workspace.getConfiguration('sentriflow');
  const enableDefaultRules = config.get<boolean>('enableDefaultRules', true);
  const packOverrides = readDisableSources().packOverrides;

  // For non-default packs, check if all vendors are disabled
  let isPackDisabled = false;
  if (!isDefault) {
    const packOverride = packOverrides[packName];
    const disabledVendors = new Set(packOverride?.disabledVendors ?? []);
    if (disabledVendors.size > 0) {
      // Get all vendors in this pack
      const vendorSet = new Set<string>();
      for (const rule of pack.rules) {
        ruleVendors(rule).forEach((v) => vendorSet.add(v));
      }
      // Check if all non-common vendors are disabled
      isPackDisabled = Array.from(vendorSet).every(
        (v) => v === 'common' || disabledVendors.has(v)
      );
    }
  }

  interface ActionItem extends vscode.QuickPickItem {
    action: 'details' | 'vendors' | 'rules' | 'disable' | 'enable' | 'back';
  }

  const actions: ActionItem[] = [
    {
      label: '$(info) View Details',
      description: 'Show pack metadata in output channel',
      action: 'details',
    },
    {
      label: '$(list-unordered) View All Rules',
      description: `Browse ${
        isDefault ? allRules.length : pack.rules.length
      } rules with descriptions`,
      action: 'rules',
    },
  ];

  // Add disable/enable option
  if (isDefault) {
    // For default pack, toggle sentriflow.enableDefaultRules
    if (enableDefaultRules) {
      actions.splice(1, 0, {
        label: '$(circle-slash) Disable Pack',
        description: 'Disable all default rules',
        action: 'disable',
      });
    } else {
      actions.splice(1, 0, {
        label: '$(check) Enable Pack',
        description: 'Enable default rules',
        action: 'enable',
      });
    }
  } else {
    // For external packs, toggle all vendors
    actions.splice(1, 0, {
      label: '$(settings-gear) Manage Vendors',
      description: 'Enable/disable vendors for this pack',
      action: 'vendors',
    });

    if (isPackDisabled) {
      actions.splice(2, 0, {
        label: '$(check) Enable Pack',
        description: 'Enable all vendors for this pack',
        action: 'enable',
      });
    } else {
      actions.splice(2, 0, {
        label: '$(circle-slash) Disable Pack',
        description: 'Disable all vendors for this pack',
        action: 'disable',
      });
    }
  }

  actions.push({
    label: '$(arrow-left) Back',
    description: 'Return to pack list',
    action: 'back',
  });

  const action = await vscode.window.showQuickPick(actions, {
    placeHolder: `${packName} - Select action`,
    title: `SENTRIFLOW: ${packName}`,
  });

  if (!action) return;

  switch (action.action) {
    case 'details':
      state.outputChannel.show(true);
      state.outputChannel.appendLine(
        formatPackDetails(pack, isDefault ? allRules : pack.rules)
      );
      break;
    case 'vendors':
      await managePackVendors(packName, pack);
      break;
    case 'rules':
      await showPackRules(packName, pack, isDefault);
      break;
    case 'disable':
      await disablePack(packName, pack, isDefault);
      break;
    case 'enable':
      await enablePack(packName, pack, isDefault);
      break;
    case 'back':
      await cmdShowRulePacks();
      break;
  }
}

/**
 * Disable a pack entirely
 */
async function disablePack(
  packName: string,
  pack: RulePack,
  isDefault: boolean
): Promise<void> {
  const config = vscode.workspace.getConfiguration('sentriflow');

  if (isDefault) {
    // Disable default rules via configuration
    await config.update('enableDefaultRules', false, settingsTarget());
    vscode.window.showInformationMessage('SENTRIFLOW: Default rules disabled');
  } else {
    // Disable all vendors for this pack
    const vendorSet = new Set<string>();
    for (const rule of pack.rules) {
      ruleVendors(rule).forEach((v) => vendorSet.add(v));
    }
    const allVendors = Array.from(vendorSet).filter((v) => v !== 'common');

    if (allVendors.length > 0) {
      await updatePackOverride(packName, { disableVendors: allVendors });
    }

    vscode.window.showInformationMessage(
      `SENTRIFLOW: Pack '${packName}' disabled`
    );
  }

  rescanActiveEditor();
}

/**
 * Enable a pack (re-enable all vendors or default rules)
 */
async function enablePack(
  packName: string,
  _pack: RulePack,
  isDefault: boolean
): Promise<void> {
  const config = vscode.workspace.getConfiguration('sentriflow');

  if (isDefault) {
    // Enable default rules via configuration
    await config.update('enableDefaultRules', true, settingsTarget());
    vscode.window.showInformationMessage('SENTRIFLOW: Default rules enabled');
  } else {
    // Turn every vendor of this pack back on (category switches are kept)
    const disabledVendors =
      readDisableSources().packOverrides[packName]?.disabledVendors ?? [];
    await updatePackOverride(packName, { enableVendors: disabledVendors });

    vscode.window.showInformationMessage(
      `SENTRIFLOW: Pack '${packName}' enabled`
    );
  }

  rescanActiveEditor();
}

/**
 * Manage vendor settings for a pack
 */
async function managePackVendors(
  packName: string,
  pack: RulePack
): Promise<void> {
  // Get unique vendors in this pack
  const vendorSet = new Set<string>();
  for (const rule of pack.rules) {
    ruleVendors(rule).forEach((v) => vendorSet.add(v));
  }
  const vendors = Array.from(vendorSet).sort();

  if (vendors.length === 0) {
    vscode.window.showInformationMessage(
      'This pack has no vendor-specific rules.'
    );
    return;
  }

  // Get current disabled vendors
  const overrides = readDisableSources().packOverrides;
  const currentDisabled = new Set(overrides[packName]?.disabledVendors ?? []);

  // Count rules per vendor
  const vendorCounts = new Map<string, number>();
  for (const rule of pack.rules) {
    const v = rule.vendor
      ? Array.isArray(rule.vendor)
        ? rule.vendor.join(',')
        : rule.vendor
      : 'common';
    vendorCounts.set(v, (vendorCounts.get(v) ?? 0) + 1);
  }

  // Build multi-select items
  interface VendorItem extends vscode.QuickPickItem {
    vendorId: string;
  }

  const items: VendorItem[] = vendors.map((v) => ({
    label: v,
    description: `${vendorCounts.get(v) ?? 0} rules`,
    picked: !currentDisabled.has(v),
    vendorId: v,
  }));

  const selected = await vscode.window.showQuickPick(items, {
    canPickMany: true,
    placeHolder: 'Check vendors to enable, uncheck to disable',
    title: `SENTRIFLOW: ${packName} - Vendor Settings`,
  });

  if (selected === undefined) return; // User cancelled

  // Calculate newly disabled vendors
  const enabledVendors = new Set(selected.map((s) => s.vendorId));
  const disabledVendors = vendors.filter((v) => !enabledVendors.has(v));

  // Update configuration (the pack's category switches are kept)
  await updatePackOverride(packName, {
    disableVendors: disabledVendors,
    enableVendors: Array.from(enabledVendors),
  });

  const msg =
    disabledVendors.length > 0
      ? `Disabled ${disabledVendors.length} vendor(s) for ${packName}`
      : `All vendors enabled for ${packName}`;
  vscode.window.showInformationMessage(`SENTRIFLOW: ${msg}`);

  // Rescan to apply changes
  rescanActiveEditor();
}

/**
 * Show all rules in a pack with their details
 */
async function showPackRules(
  packName: string,
  pack: RulePack,
  isDefault: boolean
): Promise<void> {
  const rules = isDefault ? allRules : pack.rules;

  // Current state of each rule, from every disable source
  const sources = readDisableSources();

  interface RuleItem extends vscode.QuickPickItem {
    ruleId: string;
  }

  const items: RuleItem[] = rules.map((rule) => {
    const state = ruleState(rule, packName, DEFAULT_PACK_NAME, sources);
    const levelIcon =
      rule.metadata.level === 'error'
        ? '$(error)'
        : rule.metadata.level === 'warning'
        ? '$(warning)'
        : '$(info)';
    const statusIcon = STATUS_ICONS[state];
    const vendor = ruleVendors(rule).join(', ');

    return {
      label: `${statusIcon} ${levelIcon} ${rule.id}`,
      description: `${vendor}${STATUS_SUFFIX[state]}`,
      detail:
        rule.metadata.remediation ??
        rule.metadata.description ??
        'No description',
      ruleId: rule.id,
    };
  });

  // Add back option at the top
  items.unshift({
    label: '$(arrow-left) Back to pack actions',
    description: '',
    ruleId: '',
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: `${rules.length} rules - Select to view/toggle`,
    title: `SENTRIFLOW: ${packName} - Rules`,
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) return;

  if (!selected.ruleId) {
    await showPackActions(packName);
    return;
  }

  // Show rule action menu
  await showRuleActions(selected.ruleId, packName, pack, isDefault);
}

/**
 * Show action menu for a specific rule
 */
async function showRuleActions(
  ruleId: string,
  packName: string,
  pack: RulePack,
  isDefault: boolean
): Promise<void> {
  const state = getState();
  const rules = isDefault ? allRules : pack.rules;
  const rule = rules.find((r) => r.id === ruleId);
  if (!rule) return;

  // Check if rule is disabled (by id, vendor, category or its pack)
  const ruleStatus = ruleState(rule, packName, DEFAULT_PACK_NAME, readDisableSources());
  const isDisabled = ruleStatus !== 'enabled';

  interface ActionItem extends vscode.QuickPickItem {
    action: 'details' | 'toggle' | 'back';
  }

  const actions: ActionItem[] = [
    {
      label: '$(info) View Details',
      description: 'Show rule metadata in output channel',
      action: 'details',
    },
    {
      label: isDisabled
        ? '$(check) Enable Rule'
        : '$(circle-slash) Disable Rule',
      description: isDisabled
        ? 'Turn the rule on (and its vendor and category, if they are off)'
        : 'Add to disabled rules list',
      action: 'toggle',
    },
    {
      label: '$(arrow-left) Back to rules list',
      description: '',
      action: 'back',
    },
  ];

  const action = await vscode.window.showQuickPick(actions, {
    placeHolder: `${ruleId} - Select action`,
    title: `SENTRIFLOW: ${ruleId}`,
  });

  if (!action) return;

  switch (action.action) {
    case 'details':
      state.outputChannel.show(true);
      state.outputChannel.appendLine(`\n${'='.repeat(60)}`);
      state.outputChannel.appendLine(`Rule: ${rule.id}`);
      state.outputChannel.appendLine(`${'='.repeat(60)}`);
      state.outputChannel.appendLine(
        `Status:      ${ruleStatus === 'enabled' ? 'Enabled' : ruleStatus === 'partial' ? 'Partly disabled' : 'DISABLED'}`
      );
      state.outputChannel.appendLine(`Level:       ${rule.metadata.level}`);
      state.outputChannel.appendLine(`Vendor:      ${rule.vendor ?? 'common'}`);
      state.outputChannel.appendLine(`Selector:    ${formatSelectors(rule)}`);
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
      state.outputChannel.appendLine('');
      // Stay in rule actions
      await showRuleActions(ruleId, packName, pack, isDefault);
      break;

    case 'toggle':
      if (isDisabled) {
        await enableRulesInPack(packName, [rule], rules);
      } else {
        await updateRuleIds(packName, { disable: [ruleId] });
      }
      getState().rulesTreeProvider.refresh();
      rescanActiveEditor();
      // Return to rules list to see updated state
      await showPackRules(packName, pack, isDefault);
      break;

    case 'back':
      await showPackRules(packName, pack, isDefault);
      break;
  }
}
