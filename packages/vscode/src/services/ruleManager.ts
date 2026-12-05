/**
 * Rule Manager Service
 *
 * Manages rule state, filtering, and toggling.
 * Provides functions for querying and manipulating rules across packs.
 */

import * as vscode from 'vscode';
import { compileJsonRule, getAvailableVendors } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';
import { getState } from '../state/context';
import { parseCommaSeparated } from '../utils/helpers';
import {
  CUSTOM_RULES_PACK,
  applyPackOverrideChange,
  enableGroupPlan,
  listForScope,
  normalizePackOverrides,
  packOverridesForScope,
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

let builtInVendorsCache: ReadonlyMap<IRule, readonly string[]> | undefined;

/**
 * For each built-in rule object, the vendors whose scans run it: the same
 * getRulesByVendor lists the scan selects from. The built-in rules do not
 * change while the extension runs, so this is built once.
 */
export function builtInVendors(): ReadonlyMap<IRule, readonly string[]> {
  if (builtInVendorsCache === undefined) {
    const map = new Map<IRule, string[]>();
    for (const vendor of getAvailableVendors()) {
      for (const rule of getRulesByVendor(vendor)) {
        const list = map.get(rule);
        if (list === undefined) map.set(rule, [vendor]);
        else if (!list.includes(vendor)) list.push(vendor);
      }
    }
    builtInVendorsCache = map;
  }
  return builtInVendorsCache;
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
    // A pack that is turned off (blockedPacks) makes no requests: they stop
    // at once when it is blocked and come back when it is unblocked
    if (!pack.disables || packsOff.has(pack.name)) continue;
    if (pack.disables.all) all = true;
    for (const id of pack.disables.rules ?? []) requestedRules.add(id);
    for (const vendor of pack.disables.vendors ?? []) requestedVendors.add(vendor);
  }

  // The built-in rules each requested vendor's scans run (some run no common rules)
  const vendorRuleIds = new Map<string, ReadonlySet<string>>();
  for (const vendor of requestedVendors) {
    vendorRuleIds.set(vendor, new Set(getRulesByVendor(vendor).map((rule) => rule.id)));
  }

  return {
    disabledRules,
    packOverrides: normalizePackOverrides(config.get<unknown>('packOverrides', {})),
    packsOff,
    defaultRequests: { all, rules: requestedRules, vendors: requestedVendors, vendorRuleIds },
    builtInVendors: builtInVendors(),
  };
}

/**
 * The value of `key` in the settings scopes below `target`: user settings
 * under workspace settings. Nothing lies below user settings but defaults,
 * which are empty for the settings written here.
 */
function lowerScopeValue(key: string, target: vscode.ConfigurationTarget): unknown {
  if (target !== vscode.ConfigurationTarget.Workspace) return undefined;
  return vscode.workspace.getConfiguration('sentriflow').inspect<unknown>(key)?.globalValue;
}

/**
 * Write a list setting so that its effective value becomes `next`, whichever
 * scope the current value comes from: the full list goes to the target scope
 * (workspace with a folder open), and an empty list is written as `[]` while
 * user settings still hold entries, because VS Code does not merge arrays
 * across scopes. Returns whether the effective value changed.
 */
export async function writeListSetting(key: string, next: readonly string[]): Promise<boolean> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const current = updateDisabledRules(config.get<string[]>(key, []), [], true);
  if (current.join('\n') === next.join('\n')) return false;
  const target = settingsTarget();
  await config.update(key, listForScope(next, lowerScopeValue(key, target)), target);
  return true;
}

/**
 * Change one pack's entry in `sentriflow.packOverrides`, keeping its other
 * switches and every other pack. Every writer of the setting goes through
 * this, so a vendor change never drops the pack's category switches. The new
 * value is computed from the effective (merged) value and written to the
 * target scope, masking switches that user settings still hold. Returns
 * whether the effective value changed.
 */
export async function updatePackOverride(
  pack: string,
  change: PackOverrideChange
): Promise<boolean> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const current = normalizePackOverrides(config.get<unknown>('packOverrides', {}));
  const next = applyPackOverrideChange(current, pack, change);
  if (JSON.stringify(normalizePackOverrides(next)) === JSON.stringify(current)) return false;
  const target = settingsTarget();
  await config.update(
    'packOverrides',
    packOverridesForScope(next, lowerScopeValue('packOverrides', target)),
    target
  );
  return true;
}

/**
 * Change the disabled-rules settings: ids in `change.disable` are added to
 * `customRules.disabledRules` for the Custom Rules pack and to
 * `disabledRules` otherwise; ids in `change.enable` are removed from both
 * lists and from the extension API's list, so an enabled rule really runs.
 * Each setting is written at most once. Returns whether anything changed.
 */
export async function updateRuleIds(
  pack: string | undefined,
  change: { readonly enable?: readonly string[]; readonly disable?: readonly string[] }
): Promise<boolean> {
  const enable = change.enable ?? [];
  const disable = change.disable ?? [];
  if (enable.length === 0 && disable.length === 0) return false;

  const config = vscode.workspace.getConfiguration('sentriflow');
  const own = pack === CUSTOM_RULES_PACK ? 'customRules.disabledRules' : 'disabledRules';
  let changed = false;
  for (const key of ['disabledRules', 'customRules.disabledRules']) {
    let next = updateDisabledRules(config.get<string[]>(key, []), enable, false);
    if (key === own) next = updateDisabledRules(next, disable, true);
    changed = (await writeListSetting(key, next)) || changed;
  }

  const state = getState();
  let apiChanged = false;
  for (const id of enable) apiChanged = state.disabledRuleIds.delete(id) || apiChanged;
  if (apiChanged) state.rulesVersion++;
  return changed || apiChanged;
}

/** Ids that packs other than `packName` provide (built-in, registered, custom). */
function idsOfOtherPacks(packName: string): Set<string> {
  const state = getState();
  const ids = new Set<string>();
  if (packName !== state.defaultPack.name) {
    for (const rule of allRules) ids.add(rule.id);
  }
  for (const [name, pack] of state.registeredPacks) {
    if (name === packName) continue;
    for (const rule of pack.rules) ids.add(rule.id);
  }
  if (packName !== CUSTOM_RULES_PACK && state.customRulesLoader) {
    for (const rule of state.customRulesLoader.getRulesForDisplay()) ids.add(rule.id);
  }
  return ids;
}

/**
 * The plan that turns `rules` of `packName` fully on (see `enableGroupPlan`),
 * computed against `sources`. Pass `vendorId` for a vendor node, or a
 * category node under one, whose rules are turned on for that vendor's files.
 * Ids that another pack also provides are never added to the disabled list
 * (it is global by id).
 */
export function planEnable(
  packName: string,
  rules: readonly IRule[],
  packRules: readonly IRule[],
  sources: DisableSources,
  vendorId?: string
): EnableRulePlan {
  return enableGroupPlan(rules, packName, getState().defaultPack.name, packRules, sources, {
    vendorId,
    otherPackIds: idsOfOtherPacks(packName),
  });
}

/**
 * Write an enable plan: one `packOverrides` update for the switches, one
 * update per disabled-rules setting for the ids. Returns whether anything
 * changed.
 */
export async function writeEnablePlan(packName: string, plan: EnableRulePlan): Promise<boolean> {
  let changed = false;
  if (plan.enableVendors.length > 0 || plan.enableCategories.length > 0) {
    changed = await updatePackOverride(packName, {
      enableVendors: plan.enableVendors,
      enableCategories: plan.enableCategories,
    });
  }
  return (
    (await updateRuleIds(packName, { enable: plan.enableRules, disable: plan.disableRules })) ||
    changed
  );
}

/**
 * Turn a pack's own switch on or off: `enableDefaultRules` for the built-in
 * pack, `customRules.enabled` for custom rules, `blockedPacks` for the others.
 * Turning the built-in or custom pack on also takes its name off a
 * hand-edited `blockedPacks`. The pack's vendor, category and rule switches
 * are left as they are, so off then on is an exact round trip. Returns the
 * settings written (none when nothing changed).
 */
export async function setPackSwitch(packName: string, on: boolean): Promise<string[]> {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const written: string[] = [];
  const key =
    packName === getState().defaultPack.name
      ? 'enableDefaultRules'
      : packName === CUSTOM_RULES_PACK
        ? 'customRules.enabled'
        : undefined;
  if (key && config.get<boolean>(key, true) !== on) {
    await config.update(key, on, settingsTarget());
    written.push(key);
  }
  if (!key || on) {
    const blocked = updateDisabledRules(config.get<string[]>('blockedPacks', []), [packName], !on);
    if (await writeListSetting('blockedPacks', blocked)) written.push('blockedPacks');
  }
  return written;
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
