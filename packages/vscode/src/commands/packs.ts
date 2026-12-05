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
  readDisableSources,
  updatePackOverride,
} from '../services/ruleManager';
import { packRuleVendors, ruleState, ruleVendors } from '../services/ruleState';
import type { RuleState } from '../services/ruleState';
import { disableNode, enableNode, packNodeState } from './ruleToggles';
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
/** A pack's state in the Show Rule Packs list, as its Rules view node shows it. */
const PACK_STATUS: Record<RuleState, string> = {
  enabled: 'Enabled',
  disabled: 'Disabled',
  partial: 'Partly disabled',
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

  // Add default pack; every pack shows its state, as its Rules view node does
  items.push({
    label: `$(package) ${DEFAULT_PACK_NAME}`,
    description: `${allRules.length} rules | Priority: 0 | ${PACK_STATUS[packNodeState(DEFAULT_PACK_NAME)]}`,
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
      description: `${pack.rules.length} rules | Priority: ${pack.priority} | ${PACK_STATUS[packNodeState(name)]}`,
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
    title: 'SentriFlow: Rule Packs',
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) return;

  if (selected.action === 'showAll') {
    state.outputChannel.show(true);
    state.outputChannel.appendLine(`\n${'#'.repeat(60)}`);
    state.outputChannel.appendLine(
      `SentriFlow Rule Packs - ${new Date().toISOString()}`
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

  // The pack's state from every disable source, as its Rules view node shows it
  const sources = readDisableSources();
  const packRules = isDefault ? allRules : pack.rules;
  const packState: RuleState = packNodeState(packName);

  interface ActionItem extends vscode.QuickPickItem {
    action: 'details' | 'vendors' | 'rules' | 'disable' | 'enable' | 'back';
  }

  const actions: ActionItem[] = [
    {
      label: '$(info) View Details',
      description: 'Show pack metadata in output channel',
      action: 'details',
    },
  ];

  // Enable and Disable do what the Rules view's pack node does
  if (packState !== 'enabled') {
    actions.push({
      label: '$(check) Enable Pack',
      description: sources.packsOff.has(packName)
        ? 'Turn the pack back on (its vendor, category and rule switches are kept)'
        : 'Turn every rule of the pack on',
      action: 'enable',
    });
  }
  if (packState !== 'disabled') {
    actions.push({
      label: '$(circle-slash) Disable Pack',
      description: 'Turn the pack off (its vendor, category and rule switches are kept)',
      action: 'disable',
    });
  }
  if (!isDefault) {
    actions.push({
      label: '$(settings-gear) Manage Vendors',
      description: 'Enable/disable vendors for this pack',
      action: 'vendors',
    });
  }
  actions.push({
    label: '$(list-unordered) View All Rules',
    description: `Browse ${packRules.length} rules with descriptions`,
    action: 'rules',
  });

  actions.push({
    label: '$(arrow-left) Back',
    description: 'Return to pack list',
    action: 'back',
  });

  const action = await vscode.window.showQuickPick(actions, {
    placeHolder: `${packName} - Select action`,
    title: `SentriFlow: ${packName}`,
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
      await disableNode({ itemType: 'pack', packName });
      break;
    case 'enable':
      await enableNode({ itemType: 'pack', packName });
      break;
    case 'back':
      await cmdShowRulePacks();
      break;
  }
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
      'SentriFlow: This pack has no vendor-specific rules.'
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
    title: `SentriFlow: ${packName} - Vendor Settings`,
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
  vscode.window.showInformationMessage(`SentriFlow: ${msg}`);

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
    const vendor = packRuleVendors(rule, packName, DEFAULT_PACK_NAME, sources).join(', ');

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
    title: `SentriFlow: ${packName} - Rules`,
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
    title: `SentriFlow: ${ruleId}`,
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
        await enableNode({ itemType: 'rule', packName, rule });
      } else {
        await disableNode({ itemType: 'rule', packName, rule });
      }
      // Return to rules list to see updated state
      await showPackRules(packName, pack, isDefault);
      break;

    case 'back':
      await showPackRules(packName, pack, isDefault);
      break;
  }
}
