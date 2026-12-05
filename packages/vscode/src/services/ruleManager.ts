/**
 * Rule Manager Service
 *
 * Manages rule state, filtering, and toggling.
 * Provides functions for querying and manipulating rules across packs.
 */

import * as vscode from 'vscode';
import { compileJsonRule } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';
import { getState } from '../state/context';
import { parseCommaSeparated } from '../utils/helpers';
import {
  CUSTOM_RULES_PACK,
  applyPackOverrideChange,
  enableGroupPlan,
  normalizePackOverrides,
  selectActiveRules,
  updateDisabledRules,
} from './ruleState';
import type {
  DisableSources,
  EnableRulePlan,
  PackOverrideChange,
} from './ruleState';

// ============================================================================
// Disabled Rules Management
// ============================================================================

/**
 * Parse disabledRules setting, handling comma-separated values.
 * Users might enter "NET-001,NET-002" as a single item instead of separate items.
 * Also includes disabled custom rules from customRules.disabledRules setting.
 */
export function getDisabledRulesSet(): Set<string> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const disabledRules = config.get<string[]>('disabledRules', []);
  const disabledCustomRules = config.get<string[]>('customRules.disabledRules', []);

  return new Set([
    ...parseCommaSeparated(disabledRules),
    ...parseCommaSeparated(disabledCustomRules),
  ]);
}

/**
 * Where settings written from the Rules view, the pack commands and the
 * Settings panel go: the workspace when a folder is open, otherwise the user
 * settings (a workspace write fails with no folder open).
 */
export function settingsTarget(): vscode.ConfigurationTarget {
  return vscode.workspace.workspaceFolders?.length
    ? vscode.ConfigurationTarget.Workspace
    : vscode.ConfigurationTarget.Global;
}

/**
 * Read every disable source from settings and extension state. The scan
 * (getAllRules) and the Rules view (RulesTreeProvider.currentSources) both
 * use this, so they always agree.
 */
export function readDisableSources(): DisableSources {
  const state = getState();
  const config = vscode.workspace.getConfiguration('sentriflow');

  const disabledRules = new Set([
    ...getDisabledRulesSet(),
    ...state.disabledRuleIds,
  ]);

  const packsOff = new Set(config.get<string[]>('blockedPacks', []));
  if (!config.get<boolean>('enableDefaultRules', true)) {
    packsOff.add(state.defaultPack.name);
  }
  if (!config.get<boolean>('customRules.enabled', true)) {
    packsOff.add(CUSTOM_RULES_PACK);
  }

  let all = false;
  const requestedRules = new Set<string>();
  const requestedVendors = new Set<string>();
  for (const pack of state.registeredPacks.values()) {
    if (!pack.disables) continue;
    if (pack.disables.all) all = true;
    for (const id of pack.disables.rules ?? []) requestedRules.add(id);
    for (const vendor of pack.disables.vendors ?? []) requestedVendors.add(vendor);
  }

  return {
    disabledRules,
    packOverrides: normalizePackOverrides(config.get<unknown>('packOverrides', {})),
    packsOff,
    defaultRequests: { all, rules: requestedRules, vendors: requestedVendors },
  };
}

/**
 * Change one pack's entry in `sentriflow.packOverrides`, keeping its other
 * switches and every other pack. Every writer of the setting goes through
 * this, so a vendor change never drops the pack's category switches.
 */
export async function updatePackOverride(
  pack: string,
  change: PackOverrideChange
): Promise<void> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const current = normalizePackOverrides(config.get<unknown>('packOverrides', {}));
  await config.update(
    'packOverrides',
    applyPackOverrideChange(current, pack, change),
    settingsTarget()
  );
}

/**
 * Change the disabled-rules settings: ids in `change.disable` are added to
 * `customRules.disabledRules` for the Custom Rules pack and to
 * `disabledRules` otherwise; ids in `change.enable` are removed from both
 * lists and from the extension API's list, so an enabled rule really runs.
 * Each setting is written at most once.
 */
export async function updateRuleIds(
  pack: string | undefined,
  change: { readonly enable?: readonly string[]; readonly disable?: readonly string[] }
): Promise<void> {
  const enable = change.enable ?? [];
  const disable = change.disable ?? [];
  if (enable.length === 0 && disable.length === 0) return;

  const config = vscode.workspace.getConfiguration('sentriflow');
  const own = pack === CUSTOM_RULES_PACK ? 'customRules.disabledRules' : 'disabledRules';
  for (const key of ['disabledRules', 'customRules.disabledRules']) {
    const current = config.get<string[]>(key, []);
    let next = updateDisabledRules(current, enable, false);
    if (key === own) next = updateDisabledRules(next, disable, true);
    if (next.join('\n') === current.join('\n')) continue;
    await config.update(key, next.length > 0 ? next : undefined, settingsTarget());
  }

  const state = getState();
  let changed = false;
  for (const id of enable) changed = state.disabledRuleIds.delete(id) || changed;
  if (changed) state.rulesVersion++;
}

/**
 * Turn `rules` of `packName` fully on (a rule, or the rules of a vendor or
 * category node): the plan from `enableGroupPlan`, written as one
 * `packOverrides` update and one update per disabled-rules setting.
 */
export async function enableRulesInPack(
  packName: string,
  rules: readonly IRule[],
  packRules: readonly IRule[]
): Promise<EnableRulePlan> {
  const state = getState();
  const plan = enableGroupPlan(
    rules,
    packName,
    state.defaultPack.name,
    packRules,
    readDisableSources()
  );
  if (plan.enableVendors.length > 0 || plan.enableCategories.length > 0) {
    await updatePackOverride(packName, {
      enableVendors: plan.enableVendors,
      enableCategories: plan.enableCategories,
    });
  }
  await updateRuleIds(packName, { enable: plan.enableRules, disable: plan.disableRules });
  return plan;
}

// ============================================================================
// Rule Retrieval
// ============================================================================

/**
 * Get all rules from all packs, filtered by vendor and respecting priorities.
 *
 * Rule resolution order:
 * 1. Default pack rules (priority 0) - filtered by vendor, can be disabled
 * 2. Registered packs sorted by priority (higher wins)
 * 3. Same rule ID: higher priority pack wins
 *
 * @param vendorId Optional vendor ID to filter rules. If not provided, returns all rules.
 */
export function getAllRules(vendorId?: string): IRule[] {
  const state = getState();

  // Custom rules are compiled rule by rule, so one invalid rule does not drop the others
  const customRules: IRule[] = [];
  if (state.customRulesLoader) {
    for (const jsonRule of state.customRulesLoader.getRules(true)) {
      try {
        customRules.push(compileJsonRule(jsonRule));
      } catch (error) {
        state.outputChannel.appendLine(
          `[Custom Rules] Skipped rule: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    }
  }

  const rules = selectActiveRules({
    defaultPack: state.defaultPack.name,
    defaultRules: vendorId ? getRulesByVendor(vendorId) : allRules,
    packs: Array.from(state.registeredPacks.values()),
    customRules,
    sources: readDisableSources(),
    vendorId,
  });

  // Update state's rule map for O(1) lookup in diagnostics
  state.currentRuleMap = new Map(rules.map((r) => [r.id, r]));

  return rules;
}

/**
 * Get a rule by its ID from the current rule map.
 */
export function getRuleById(ruleId: string): IRule | undefined {
  const state = getState();
  return state.currentRuleMap.get(ruleId);
}

// ============================================================================
// Rule Toggling
// ============================================================================

/**
 * Toggle a rule's enabled/disabled state by id.
 */
export async function toggleRule(
  ruleId: string,
  currentlyDisabled: boolean,
  isCustomRule: boolean = false
): Promise<void> {
  await updateRuleIds(
    isCustomRule ? CUSTOM_RULES_PACK : undefined,
    currentlyDisabled ? { enable: [ruleId] } : { disable: [ruleId] }
  );
}
