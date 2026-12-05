/**
 * Rules Commands
 *
 * Commands for managing rules via tree view and command palette.
 * Includes toggle, filter, and detail viewing operations.
 */

import * as vscode from 'vscode';
import * as path from 'path';
import { getAvailableVendorInfo, getVendor, detectVendorWithConfidence } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { RuleTreeItem } from '../providers/RulesTreeProvider';
import { getState } from '../state/context';
import {
  getDisabledRulesSet,
  enableRulesInPack,
  readDisableSources,
  settingsTarget,
  toggleRule as toggleRuleService,
  updatePackOverride,
  updateRuleIds,
  writeListSetting,
} from '../services/ruleManager';
import type { EnableResult } from '../services/ruleManager';
import {
  CUSTOM_RULES_PACK,
  namesNoVendor,
  ruleState,
  ruleVendors,
  updateDisabledRules,
  vendorGroupStateOf,
} from '../services/ruleState';
import type { DisableSources, RuleState } from '../services/ruleState';
import { rescanActiveEditor, scheduleScan, runScan } from '../services/scanner';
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

/** `'a'`, `'a' and 'b'`, `'a', 'b' and 'c'`. */
function quotedList(values: readonly string[]): string {
  const quoted = values.map((v) => `'${v}'`);
  if (quoted.length <= 1) return quoted.join('');
  return `${quoted.slice(0, -1).join(', ')} and ${quoted[quoted.length - 1] ?? ''}`;
}

/** `1 other rule` / `3 other rules`. */
function otherRules(count: number): string {
  return `${count} other ${count === 1 ? 'rule' : 'rules'}`;
}

/**
 * What an enable did, for the confirmation message: the switches turned back
 * on, how many other rules come back with them (rules that were off only on
 * that vendor's files run again everywhere, since the disabled list is global
 * by id), and how many other rules stay disabled.
 */
function describeEnable(result: EnableResult): string {
  const { plan, comeBack } = result;
  const parts: string[] = [];
  if (plan.enableVendors.length > 0) {
    parts.push(`${plan.enableVendors.length > 1 ? 'vendors' : 'vendor'} ${quotedList(plan.enableVendors)} enabled`);
  }
  if (plan.enableCategories.length > 0) {
    parts.push(`${plan.enableCategories.length > 1 ? 'categories' : 'category'} ${quotedList(plan.enableCategories)} enabled`);
  }
  if (comeBack.length > 0) {
    parts.push(`${otherRules(comeBack.length)} ${comeBack.length === 1 ? 'comes' : 'come'} back with it`);
  }
  if (plan.disableRules.length > 0) {
    parts.push(`${otherRules(plan.disableRules.length)} ${plan.disableRules.length === 1 ? 'stays' : 'stay'} disabled`);
  }
  return parts.length > 0 ? ` - ${parts.join(', ')}` : '';
}

/** Whether `rule` is on: for `vendorId`'s files on a vendor node, otherwise for every vendor. */
function isOn(rule: IRule, packName: string, sources: DisableSources, vendorId: string | undefined): boolean {
  const defaultPack = getState().defaultPack.name;
  const state =
    vendorId !== undefined
      ? vendorGroupStateOf([rule], packName, defaultPack, sources, vendorId)
      : ruleState(rule, packName, defaultPack, sources);
  return state === 'enabled';
}

/**
 * After an enable, say why rules that are still off cannot be turned on from
 * here: they name no vendor, their pack is off, or a registered pack's
 * `disables` request names them. Returns whether every rule is on.
 */
function explainStillOff(rules: readonly IRule[], packName: string, vendorId?: string): boolean {
  const state = getState();
  const sources = readDisableSources();
  const off = rules.filter((rule) => !isOn(rule, packName, sources, vendorId));
  if (off.length === 0) return true;

  const noVendor = off.filter(namesNoVendor);
  if (noVendor.length > 0) {
    vscode.window.showWarningMessage(
      `SENTRIFLOW: ${quotedList(noVendor.map((r) => r.id))} ${noVendor.length === 1 ? 'names' : 'name'} no vendor ("vendor": []), so ${noVendor.length === 1 ? 'it never runs' : 'they never run'}. Name the vendors in the custom rules file, or remove the empty list.`
    );
  }
  if (sources.packsOff.has(packName)) {
    vscode.window.showWarningMessage(
      `SENTRIFLOW: Pack '${packName}' is disabled, so its rules do not run. Enable the pack to run them.`
    );
  } else if (packName === state.defaultPack.name) {
    const withoutRequests: DisableSources = {
      ...sources,
      defaultRequests: { all: false, rules: new Set(), vendors: new Set() },
    };
    const requested = off.filter((rule) => isOn(rule, packName, withoutRequests, vendorId));
    if (requested.length > 0) {
      // Name the packs whose own request keeps one of these rules off
      const askers = Array.from(state.registeredPacks.values())
        .filter((pack) => {
          const d = pack.disables;
          if (!d) return false;
          const only: DisableSources = {
            ...withoutRequests,
            defaultRequests: {
              all: d.all === true,
              rules: new Set(d.rules ?? []),
              vendors: new Set<string>(d.vendors ?? []),
              vendorRuleIds: sources.defaultRequests.vendorRuleIds,
            },
          };
          return requested.some((rule) => !isOn(rule, packName, only, vendorId));
        })
        .map((pack) => pack.name);
      const one = requested.length === 1;
      vscode.window.showWarningMessage(
        `SENTRIFLOW: ${requested.length} built-in ${one ? 'rule stays' : 'rules stay'} off because the rule pack ${quotedList(askers)} ${askers.length > 1 ? 'ask' : 'asks'} to disable ${one ? 'it' : 'them'}. Disable that pack to run ${one ? 'it' : 'them'}.`
      );
    }
  }
  return false;
}

/**
 * Disable a tree item (pack, vendor, category or rule). Vendor and category
 * switches are pack-wide: a vendor switch applies to that vendor's files, a
 * category switch to the whole pack, also when the node sits under a vendor.
 * Nothing is written, and the message says so, when the switch is already off.
 */
export async function cmdDisableTreeItem(item: RuleTreeItem): Promise<void> {
  if (!item) return;

  const state = getState();
  const packName = item.packName;

  switch (item.itemType) {
    case 'pack': {
      if (!packName) return;
      if (!(await setPackSwitch(packName, false))) {
        vscode.window.showInformationMessage(`SENTRIFLOW: Pack '${packName}' is already disabled`);
      } else if (packName === DEFAULT_PACK_NAME) {
        vscode.window.showInformationMessage(`SENTRIFLOW: Default rules disabled`);
      } else if (packName === CUSTOM_RULES_PACK) {
        vscode.window.showInformationMessage(`SENTRIFLOW: Custom rules disabled`);
      } else {
        vscode.window.showInformationMessage(`SENTRIFLOW: Pack '${packName}' disabled`);
      }
      break;
    }

    case 'vendor': {
      const vendorId = item.vendorId;
      if (!packName || !vendorId) return;
      const changed = await updatePackOverride(packName, { disableVendors: [vendorId] });
      vscode.window.showInformationMessage(
        changed
          ? `SENTRIFLOW: Vendor '${vendorId}' in pack '${packName}' disabled (applies to ${vendorId} files)`
          : `SENTRIFLOW: Vendor '${vendorId}' in pack '${packName}' is already disabled`
      );
      break;
    }

    case 'category': {
      const categoryId = item.categoryId;
      if (!packName || !categoryId) return;
      const changed = await updatePackOverride(packName, { disableCategories: [categoryId] });
      vscode.window.showInformationMessage(
        changed
          ? `SENTRIFLOW: Category '${categoryId}' in pack '${packName}' disabled (applies to the whole pack)`
          : `SENTRIFLOW: Category '${categoryId}' in pack '${packName}' is already disabled`
      );
      break;
    }

    case 'rule': {
      if (!item.rule) return;
      await updateRuleIds(packName, { disable: [item.rule.id] });
      break;
    }
  }
  state.rulesTreeProvider.refresh();
  rescanActiveEditor();
}

/**
 * Turn a pack's own switch on or off: `enableDefaultRules` for the built-in
 * pack, `customRules.enabled` for custom rules, `blockedPacks` for the others.
 * Returns whether the setting changed.
 */
async function setPackSwitch(packName: string, on: boolean): Promise<boolean> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const key =
    packName === DEFAULT_PACK_NAME
      ? 'enableDefaultRules'
      : packName === CUSTOM_RULES_PACK
        ? 'customRules.enabled'
        : undefined;
  if (key) {
    if (config.get<boolean>(key, true) === on) return false;
    await config.update(key, on, settingsTarget());
    return true;
  }
  const blocked = updateDisabledRules(config.get<string[]>('blockedPacks', []), [packName], !on);
  return writeListSetting('blockedPacks', blocked);
}

/**
 * Enable a tree item (pack, vendor, category or rule). The item's rules are
 * turned fully on (a vendor node's for that vendor's files): the pack switch
 * and the vendor and category switches they need come back on, their ids
 * leave the disabled list, and the other rules that were fully off and would
 * come on through those switches are added to the disabled list, so they stay
 * off. Rules that were off only on that vendor's files come back too, because
 * the disabled list is global by id; the message counts them.
 */
export async function cmdEnableTreeItem(item: RuleTreeItem): Promise<void> {
  if (!item) return;

  const state = getState();
  const packName = item.packName;
  if (!packName) return;
  if (!['pack', 'vendor', 'category', 'rule'].includes(item.itemType)) return;

  const provider = state.rulesTreeProvider;
  const packRules = provider.getPackRules(packName);
  const switchChanged = item.itemType === 'pack' ? await setPackSwitch(packName, true) : false;
  const rules =
    item.itemType === 'pack'
      ? packRules
      : item.rule
        ? [item.rule]
        : provider.getNodeRules(packName, item.vendorId, item.categoryId);
  const vendorScope = item.itemType === 'vendor' ? item.vendorId : undefined;
  const result = await enableRulesInPack(packName, rules, packRules, vendorScope);

  const what =
    item.itemType === 'pack'
      ? `Pack '${packName}'`
      : item.itemType === 'rule'
        ? `Rule '${item.rule?.id ?? item.label}'`
        : item.itemType === 'vendor'
          ? `Vendor '${item.vendorId ?? item.label}' in pack '${packName}'`
          : `Category '${item.categoryId ?? item.label}' in pack '${packName}'`;

  const allOn = explainStillOff(rules, packName, vendorScope);
  if (switchChanged || result.changed) {
    vscode.window.showInformationMessage(`SENTRIFLOW: ${what} enabled${describeEnable(result)}`);
  } else if (allOn) {
    vscode.window.showInformationMessage(`SENTRIFLOW: ${what} is already enabled`);
  }

  state.rulesTreeProvider.refresh();
  rescanActiveEditor();
}

/**
 * Copy rule ID to clipboard
 */
export async function cmdCopyRuleId(item: RuleTreeItem): Promise<void> {
  if (!item || !item.rule) return;
  await vscode.env.clipboard.writeText(item.rule.id);
  vscode.window.showInformationMessage(
    `SENTRIFLOW: Copied '${item.rule.id}' to clipboard`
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
    isEnabled: boolean;
  }

  const config = vscode.workspace.getConfiguration('sentriflow');
  const enableDefaultRules = config.get<boolean>('enableDefaultRules', true);
  const blockedPacks = new Set(config.get<string[]>('blockedPacks', []));

  const items: PackPickItem[] = [];

  // Default pack
  items.push({
    label: `${
      enableDefaultRules ? '$(check)' : '$(circle-slash)'
    } ${DEFAULT_PACK_NAME}`,
    description: enableDefaultRules ? 'Enabled' : 'Disabled',
    detail: `${allRules.length} rules`,
    packName: DEFAULT_PACK_NAME,
    isEnabled: enableDefaultRules,
  });

  // External packs
  for (const [name, pack] of state.registeredPacks) {
    const isEnabled = !blockedPacks.has(name);
    items.push({
      label: `${isEnabled ? '$(check)' : '$(circle-slash)'} ${name}`,
      description: isEnabled ? 'Enabled' : 'Disabled',
      detail: `${pack.rules.length} rules | ${pack.publisher}`,
      packName: name,
      isEnabled,
    });
  }

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select a pack to toggle',
    title: 'SENTRIFLOW: Toggle Pack',
  });

  if (!selected) return;

  // Create a synthetic tree item to reuse toggle logic
  const item = new RuleTreeItem(
    selected.packName,
    vscode.TreeItemCollapsibleState.None,
    'pack',
    selected.packName,
    undefined,
    undefined,
    undefined,
    selected.isEnabled
  );

  // Toggle: if enabled, disable it; if disabled, enable it
  if (selected.isEnabled) {
    await cmdDisableTreeItem(item);
  } else {
    await cmdEnableTreeItem(item);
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

  const overrides = readDisableSources().packOverrides;

  const items: VendorPickItem[] = [];

  // Collect vendors from default pack
  const defaultVendors = new Set<string>();
  for (const rule of allRules) {
    ruleVendors(rule).forEach((v) => defaultVendors.add(v));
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
    title: 'SENTRIFLOW: Toggle Vendor',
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
      'SENTRIFLOW: All rules are already disabled'
    );
    return;
  }

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Type to search rules to disable...',
    title: 'SENTRIFLOW: Disable Rule',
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
    vscode.window.showInformationMessage('SENTRIFLOW: No rules are disabled');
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
    title: 'SENTRIFLOW: Enable Disabled Rule',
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
  state.outputChannel.appendLine('SENTRIFLOW: Disabled Items Summary');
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
    title: 'Filter Tags by Type',
  });

  if (selected) {
    await config.update(
      'tagTypeFilter',
      selected.value,
      vscode.ConfigurationTarget.Workspace
    );
    vscode.window.showInformationMessage(
      `SENTRIFLOW: Tag filter set to "${selected.value}"`
    );
  }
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
    title: 'Filter Diagnostics by Category',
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
      `SENTRIFLOW: Showing diagnostics from ${filterMsg}`
    );
  }
}

/**
 * Select vendor for current document via command palette.
 * Sets a per-document override that persists for this file.
 */
export async function cmdSelectVendor(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showErrorMessage('No active editor');
    return;
  }

  const state = getState();
  const uri = editor.document.uri.toString();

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
  const fileName = path.basename(editor.document.fileName);
  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: `Select vendor for ${fileName}`,
    title: 'SENTRIFLOW: Select Vendor for This File',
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
      const text = editor.document.getText();
      state.currentVendor = detectVendorWithConfidence(text).vendor;
    } else {
      state.currentVendor = getVendor(selected.vendorId);
    }

    // Update status bar immediately
    updateVendorStatusBar();

    // Re-scan document with forced re-parse
    runScan(editor.document, true);
  }
}
