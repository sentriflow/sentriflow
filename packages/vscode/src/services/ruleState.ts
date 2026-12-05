/**
 * Rule State
 *
 * One answer, from every disable source, to "does this rule run?" and "how
 * does this rule or group of rules show in the Rules view?". The scan selects
 * its rules with `selectActiveRules`, and every tree node (vendor, category,
 * tag, rule, and later framework and control) takes its state from
 * `ruleState`/`groupStateOf`, so the views and the scan never disagree.
 *
 * Pure: no `vscode` import, so it is tested with `bun test`.
 */

import { ruleAppliesToVendor } from '@sentriflow/core';
import type { IRule, RulePack } from '@sentriflow/core';
import { parseCommaSeparated } from '../utils/helpers';

/** Vendor id of rules that name no vendor (or name `common`): they run on every vendor's files. */
export const COMMON_VENDOR = 'common';

/** Category of rules that name none (the Rules view's existing fallback). */
export const UNCATEGORIZED = 'Uncategorized';

/** Pack name of the user's custom JSON rules. */
export const CUSTOM_RULES_PACK = 'Custom Rules';

/** Priority of the built-in pack and of custom rules (registered packs sit in between). */
const DEFAULT_PACK_PRIORITY = 0;
const CUSTOM_RULES_PRIORITY = 1000;

/** Per-pack switches, stored in `sentriflow.packOverrides` under the pack name. */
export interface PackOverride {
  readonly disabledVendors?: readonly string[];
  readonly disabledCategories?: readonly string[];
}

export interface DisableSources {
  /** sentriflow.disabledRules ∪ sentriflow.customRules.disabledRules ∪ ids disabled through the extension API (state.disabledRuleIds) */
  readonly disabledRules: ReadonlySet<string>;
  /** sentriflow.packOverrides */
  readonly packOverrides: Readonly<Record<string, PackOverride>>;
  /** 'sf-default' when enableDefaultRules is false, 'Custom Rules' when customRules.enabled is false, every blockedPacks name */
  readonly packsOff: ReadonlySet<string>;
  /** `disables` requested by registered packs; applied to the built-in pack only */
  readonly defaultRequests: {
    readonly all: boolean;
    readonly rules: ReadonlySet<string>;
    readonly vendors: ReadonlySet<string>;
    /**
     * For each vendor in `vendors`, the ids of the built-in rules a scan of
     * that vendor's files runs (getRulesByVendor). Some vendors' scans run no
     * common rules (Aruba), so a request for them does not touch common rules.
     * Without it, every common rule counts as run by every requested vendor.
     */
    readonly vendorRuleIds?: ReadonlyMap<string, ReadonlySet<string>>;
  };
  /**
   * For each built-in rule object, the vendors whose scans run it
   * (getRulesByVendor). A built-in rule counts under a vendor only when that
   * vendor's scan runs it, so the Rules view never shows a vendor the scan
   * skips. Without it, the vendors a rule names are used.
   */
  readonly builtInVendors?: ReadonlyMap<IRule, readonly string[]>;
}

/** How a rule or a group of rules shows: on for every vendor, off for every vendor, or in between. */
export type RuleState = 'enabled' | 'disabled' | 'partial';

/** The vendors a rule names, `['common']` when it names none. */
export function ruleVendors(rule: Pick<IRule, 'vendor'>): string[] {
  const vendors = Array.isArray(rule.vendor) ? rule.vendor : rule.vendor ? [rule.vendor] : [];
  return vendors.length > 0 ? [...new Set<string>(vendors)] : [COMMON_VENDOR];
}

/**
 * The vendors a rule of `pack` counts under. For the built-in pack, a named
 * vendor counts only when that vendor's scan runs the rule
 * (`sources.builtInVendors`), since that is what the scan selects; `common`
 * is kept. A rule that no named vendor's scan runs keeps the names it gives
 * (no built-in rule does).
 */
export function packRuleVendors(
  rule: IRule,
  pack: string,
  defaultPack: string,
  sources: Pick<DisableSources, 'builtInVendors'>,
): string[] {
  const named = ruleVendors(rule);
  if (pack !== defaultPack) return named;
  const scanned = sources.builtInVendors?.get(rule);
  if (scanned === undefined) return named;
  const kept = named.filter((vendor) => vendor === COMMON_VENDOR || scanned.includes(vendor));
  return kept.length > 0 ? kept : named;
}

/**
 * True for a rule with an empty vendor list (`"vendor": []`, possible in a
 * custom rule file). Such a rule applies to no vendor (`ruleAppliesToVendor`),
 * so it never runs; it is listed under `common` and shows as disabled.
 */
export function namesNoVendor(rule: Pick<IRule, 'vendor'>): boolean {
  return Array.isArray(rule.vendor) && rule.vendor.length === 0;
}

/** The categories a rule names, `['Uncategorized']` when it names none. */
export function ruleCategories(rule: Pick<IRule, 'category'>): string[] {
  const categories = Array.isArray(rule.category) ? rule.category : rule.category ? [rule.category] : [];
  return categories.length > 0 ? [...new Set(categories)] : [UNCATEGORIZED];
}

/**
 * Where a rule is evaluated: on files of one vendor (`vendorId`), on files of
 * a vendor the rule does not name (`other`), or with the vendor unknown.
 */
type Target = { readonly vendorId: string } | { readonly other: true } | { readonly unknown: true };

/** Whether a pack's vendor switches turn the rule off for the target. */
function vendorSwitchOff(vendors: readonly string[], disabled: readonly string[] | undefined, target: Target): boolean {
  if (!disabled || disabled.length === 0) return false;
  const commonOff = vendors.includes(COMMON_VENDOR) && disabled.includes(COMMON_VENDOR);
  if ('vendorId' in target) {
    return commonOff || (vendors.includes(target.vendorId) && disabled.includes(target.vendorId));
  }
  if ('other' in target) return commonOff;
  return vendors.every((v) => disabled.includes(v));
}

function activeOn(rule: IRule, pack: string, defaultPack: string, sources: DisableSources, target: Target): boolean {
  if (namesNoVendor(rule)) return false;
  if (sources.packsOff.has(pack)) return false;
  if (sources.disabledRules.has(rule.id)) return false;

  const override = sources.packOverrides[pack];
  if (override) {
    const categoriesOff = override.disabledCategories;
    if (categoriesOff && ruleCategories(rule).some((c) => categoriesOff.includes(c))) return false;
    if (vendorSwitchOff(packRuleVendors(rule, pack, defaultPack, sources), override.disabledVendors, target)) return false;
  }

  if (pack === defaultPack) {
    const requests = sources.defaultRequests;
    if (requests.all || requests.rules.has(rule.id)) return false;
    if ('vendorId' in target && requests.vendors.has(target.vendorId)) return false;
  }
  return true;
}

/**
 * Whether `rule` from `pack` runs. With `vendorId` (the scan always passes the
 * file's vendor), a vendor switch turns the rule off when it names that vendor
 * and the vendor is off, or it runs on every vendor (`common`) and `common` is
 * off. Without a `vendorId`, the rule is off when all its vendors are off.
 */
export function isRuleActive(
  rule: IRule,
  pack: string,
  defaultPack: string,
  sources: DisableSources,
  vendorId?: string,
): boolean {
  const target: Target = vendorId !== undefined ? { vendorId } : { unknown: true };
  return activeOn(rule, pack, defaultPack, sources, target);
}

function combine(states: Iterable<RuleState>): RuleState {
  let enabled = false;
  let disabled = false;
  for (const state of states) {
    if (state === 'partial') return 'partial';
    if (state === 'enabled') enabled = true;
    else disabled = true;
    if (enabled && disabled) return 'partial';
  }
  return disabled ? 'disabled' : 'enabled';
}

/**
 * How `rule` from `pack` shows: evaluated for each vendor it runs on. A rule
 * that runs on every vendor (`common`) is evaluated for a vendor it does not
 * name and, in the built-in pack, for each vendor a registered pack asks to
 * turn off whose scans run that rule (those requests stop common rules on
 * that vendor's files).
 */
export function ruleState(rule: IRule, pack: string, defaultPack: string, sources: DisableSources): RuleState {
  const vendors = packRuleVendors(rule, pack, defaultPack, sources);
  const targets: Target[] = [];
  for (const vendor of vendors) {
    targets.push(vendor === COMMON_VENDOR ? { other: true } : { vendorId: vendor });
  }
  if (pack === defaultPack && vendors.includes(COMMON_VENDOR)) {
    const { vendors: requested, vendorRuleIds } = sources.defaultRequests;
    for (const vendorId of requested) {
      if (vendors.includes(vendorId)) continue;
      const scanned = vendorRuleIds?.get(vendorId);
      if (vendorRuleIds && !scanned?.has(rule.id)) continue;
      targets.push({ vendorId });
    }
  }
  return combine(targets.map((t) => (activeOn(rule, pack, defaultPack, sources, t) ? 'enabled' : 'disabled')));
}

/**
 * A vendor node's state: the state of its rules for that vendor's files.
 * With the `cisco-ios` switch off, the `cisco-ios` node shows disabled even
 * when some of its rules still run for other vendors. The `common` node holds
 * rules that run on every vendor, so it uses `groupStateOf`.
 */
export function vendorGroupStateOf(
  rules: readonly IRule[],
  pack: string,
  defaultPack: string,
  sources: DisableSources,
  vendorId: string,
): RuleState {
  if (vendorId === COMMON_VENDOR) return groupStateOf(rules, pack, defaultPack, sources);
  return combine(
    rules.map((rule) => (activeOn(rule, pack, defaultPack, sources, { vendorId }) ? 'enabled' : 'disabled')),
  );
}

/** A group's state: enabled when every rule is, disabled when every rule is, partly disabled otherwise. */
export function groupStateOf(
  rules: readonly IRule[],
  pack: string,
  defaultPack: string,
  sources: DisableSources,
): RuleState {
  return combine(rules.map((rule) => ruleState(rule, pack, defaultPack, sources)));
}

/**
 * A pack's state as its Rules view node, Toggle Pack, Show Rule Packs and the
 * Settings view show it: disabled when its own switch is off (`packsOff`),
 * otherwise the state of its rules.
 */
export function packStateOf(
  rules: readonly IRule[],
  pack: string,
  defaultPack: string,
  sources: DisableSources,
): RuleState {
  if (sources.packsOff.has(pack)) return 'disabled';
  return groupStateOf(rules, pack, defaultPack, sources);
}

/** A rule together with the pack it comes from (the By Tag section mixes packs). */
export interface PackedRule {
  readonly rule: IRule;
  readonly pack: string;
}

/** `groupStateOf` over rules from several packs. */
export function groupStateOfEntries(
  entries: readonly PackedRule[],
  defaultPack: string,
  sources: DisableSources,
): RuleState {
  return combine(entries.map((e) => ruleState(e.rule, e.pack, defaultPack, sources)));
}

export interface ActiveRuleInput {
  readonly defaultPack: string;
  /** Already narrowed with getRulesByVendor(vendorId) by the caller */
  readonly defaultRules: readonly IRule[];
  /** Registered packs */
  readonly packs: readonly RulePack[];
  /** Compiled custom rules */
  readonly customRules: readonly IRule[];
  readonly sources: DisableSources;
  readonly vendorId?: string;
}

/**
 * The rules a scan runs. Resolution order: the built-in pack (priority 0),
 * registered packs ascending by priority (equal or higher wins), custom rules
 * (1000). Only active rules take part, so a pack's version that is switched
 * off leaves the next active version of that id in place.
 */
export function selectActiveRules(input: ActiveRuleInput): IRule[] {
  const { defaultPack, sources, vendorId } = input;
  const selected = new Map<string, { rule: IRule; priority: number }>();

  for (const rule of input.defaultRules) {
    if (isRuleActive(rule, defaultPack, defaultPack, sources, vendorId)) {
      selected.set(rule.id, { rule, priority: DEFAULT_PACK_PRIORITY });
    }
  }

  const packs = [...input.packs].sort((a, b) => a.priority - b.priority);
  for (const pack of packs) {
    for (const rule of pack.rules) {
      if (vendorId !== undefined && !ruleAppliesToVendor(rule, vendorId)) continue;
      if (!isRuleActive(rule, pack.name, defaultPack, sources, vendorId)) continue;
      const existing = selected.get(rule.id);
      if (!existing || pack.priority >= existing.priority) {
        selected.set(rule.id, { rule, priority: pack.priority });
      }
    }
  }

  for (const rule of input.customRules) {
    if (vendorId !== undefined && !ruleAppliesToVendor(rule, vendorId)) continue;
    if (!isRuleActive(rule, CUSTOM_RULES_PACK, defaultPack, sources, vendorId)) continue;
    selected.set(rule.id, { rule, priority: CUSTOM_RULES_PRIORITY });
  }

  return Array.from(selected.values(), (entry) => entry.rule);
}

/**
 * `sentriflow.packOverrides` as read from settings, keeping only string
 * entries of `disabledVendors` and `disabledCategories` (a hand-edited value
 * of another shape switches nothing off rather than failing the scan).
 */
export function normalizePackOverrides(value: unknown): Record<string, PackOverride> {
  const result: Record<string, PackOverride> = {};
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return result;
  const strings = (list: unknown): string[] =>
    Array.isArray(list) ? list.filter((v): v is string => typeof v === 'string') : [];
  for (const [pack, entry] of Object.entries(value)) {
    if (typeof entry !== 'object' || entry === null) continue;
    const fields = entry as Record<string, unknown>;
    const disabledVendors = strings(fields['disabledVendors']);
    const disabledCategories = strings(fields['disabledCategories']);
    result[pack] = {
      ...(disabledVendors.length > 0 ? { disabledVendors } : {}),
      ...(disabledCategories.length > 0 ? { disabledCategories } : {}),
    };
  }
  return result;
}

/** What enabling a rule or a group writes: switches to turn back on, rule ids to take off or add to the disabled list. */
export interface EnableRulePlan {
  readonly enableVendors: string[];
  readonly enableCategories: string[];
  readonly enableRules: string[];
  readonly disableRules: string[];
}

/** A change to one pack's entry in `sentriflow.packOverrides`. */
export interface PackOverrideChange {
  readonly disableVendors?: readonly string[];
  readonly enableVendors?: readonly string[];
  readonly disableCategories?: readonly string[];
  readonly enableCategories?: readonly string[];
}

function mergeList(
  current: readonly string[] | undefined,
  add: readonly string[] | undefined,
  remove: readonly string[] | undefined,
): string[] {
  const result: string[] = [];
  for (const value of [...(current ?? []), ...(add ?? [])]) {
    if (!result.includes(value) && !(remove ?? []).includes(value)) result.push(value);
  }
  return result;
}

/**
 * `packOverrides` after `change` to `pack`'s entry; other fields and packs are
 * kept. An entry left empty is deleted, and an empty map gives `undefined`
 * (the setting is then removed).
 */
export function applyPackOverrideChange(
  current: Readonly<Record<string, PackOverride>>,
  pack: string,
  change: PackOverrideChange,
): Record<string, PackOverride> | undefined {
  const entry = current[pack] ?? {};
  const disabledVendors = mergeList(entry.disabledVendors, change.disableVendors, change.enableVendors);
  const disabledCategories = mergeList(entry.disabledCategories, change.disableCategories, change.enableCategories);

  const next: Record<string, PackOverride> = { ...current };
  delete next[pack];
  if (disabledVendors.length > 0 || disabledCategories.length > 0) {
    next[pack] = {
      ...(disabledVendors.length > 0 ? { disabledVendors } : {}),
      ...(disabledCategories.length > 0 ? { disabledCategories } : {}),
    };
  }
  return Object.keys(next).length > 0 ? next : undefined;
}

/** Options of `enableGroupPlan`. */
export interface EnableGroupOptions {
  /**
   * A vendor node's vendor: its rules are turned on for that vendor's files
   * only, so the switches of their other vendors are left alone.
   */
  readonly vendorId?: string;
  /**
   * Ids that another pack also provides. `disabledRules` is global by id, so
   * adding one would also stop the other pack's rule; such ids are never
   * added to keep rules off (they come back with the group instead).
   */
  readonly otherPackIds?: ReadonlySet<string>;
}

/**
 * The merged plan that turns every rule of a group on (pack, vendor, category,
 * and later framework and control nodes): the vendor and category switches
 * those rules need back on, their ids off the disabled list, and the other
 * rules of `packRules` that were fully off and would come on through those
 * switches added to the disabled list, so they stay off. Other rules that were
 * partly disabled (off on some vendors' files only) come fully back on, since
 * the disabled list is global by id; `planComeBack` names them.
 */
export function enableGroupPlan(
  rules: readonly IRule[],
  pack: string,
  defaultPack: string,
  packRules: readonly IRule[],
  sources: DisableSources,
  options: EnableGroupOptions = {},
): EnableRulePlan {
  const override = sources.packOverrides[pack] ?? {};
  const scope = options.vendorId !== undefined && options.vendorId !== COMMON_VENDOR ? options.vendorId : undefined;
  const enableVendors: string[] = [];
  const enableCategories: string[] = [];
  const enableRules: string[] = [];
  const add = (list: string[], value: string): void => {
    if (!list.includes(value)) list.push(value);
  };

  for (const rule of rules) {
    const on =
      scope !== undefined
        ? activeOn(rule, pack, defaultPack, sources, { vendorId: scope })
        : ruleState(rule, pack, defaultPack, sources) === 'enabled';
    if (on) continue;
    for (const vendor of packRuleVendors(rule, pack, defaultPack, sources)) {
      if (scope !== undefined && vendor !== scope && vendor !== COMMON_VENDOR) continue;
      if (override.disabledVendors?.includes(vendor)) add(enableVendors, vendor);
    }
    for (const category of ruleCategories(rule)) {
      if (override.disabledCategories?.includes(category)) add(enableCategories, category);
    }
    if (sources.disabledRules.has(rule.id)) add(enableRules, rule.id);
  }

  const groupIds = new Set(rules.map((r) => r.id));
  const disableRules: string[] = [];
  if (enableVendors.length > 0 || enableCategories.length > 0) {
    const after = sourcesAfterPlan(sources, pack, { enableVendors, enableCategories, enableRules: [], disableRules: [] });
    for (const other of packRules) {
      if (groupIds.has(other.id) || disableRules.includes(other.id)) continue;
      if (options.otherPackIds?.has(other.id)) continue;
      if (
        ruleState(other, pack, defaultPack, sources) === 'disabled' &&
        ruleState(other, pack, defaultPack, after) !== 'disabled'
      ) {
        disableRules.push(other.id);
      }
    }
  }

  return { enableVendors, enableCategories, enableRules, disableRules };
}

/** `sources` as they are once `plan` for `pack` is written. */
export function sourcesAfterPlan(sources: DisableSources, pack: string, plan: EnableRulePlan): DisableSources {
  const disabled = new Set(sources.disabledRules);
  for (const id of plan.enableRules) disabled.delete(id);
  for (const id of plan.disableRules) disabled.add(id);
  return {
    ...sources,
    disabledRules: disabled,
    packOverrides:
      applyPackOverrideChange(sources.packOverrides, pack, {
        enableVendors: plan.enableVendors,
        enableCategories: plan.enableCategories,
      }) ?? {},
  };
}

/**
 * The other rules of `packRules` (outside the group) whose state goes up once
 * `plan` is written: rules that were partly disabled and come fully back, or
 * rules another pack also provides that are not kept off.
 */
export function planComeBack(
  plan: EnableRulePlan,
  rules: readonly IRule[],
  pack: string,
  defaultPack: string,
  packRules: readonly IRule[],
  sources: DisableSources,
): string[] {
  const groupIds = new Set(rules.map((r) => r.id));
  const after = sourcesAfterPlan(sources, pack, plan);
  const rank: Record<RuleState, number> = { disabled: 0, partial: 1, enabled: 2 };
  const ids: string[] = [];
  for (const other of packRules) {
    if (groupIds.has(other.id) || ids.includes(other.id)) continue;
    if (rank[ruleState(other, pack, defaultPack, after)] > rank[ruleState(other, pack, defaultPack, sources)]) {
      ids.push(other.id);
    }
  }
  return ids;
}

/**
 * Enabling one rule: its id off the disabled list, its vendor and category
 * switches back on, and the other rules of `packRules` that were fully off
 * only through those switches added to the disabled list.
 */
export function enableRulePlan(
  rule: IRule,
  pack: string,
  defaultPack: string,
  packRules: readonly IRule[],
  sources: DisableSources,
): EnableRulePlan {
  return enableGroupPlan([rule], pack, defaultPack, packRules, sources);
}

/**
 * The value to write to one settings scope so that the effective (merged)
 * value becomes `desired`. VS Code replaces arrays across scopes, so an empty
 * list is written as `[]` while `lower` (the value of the scopes below the
 * target, such as user settings under workspace settings) still holds
 * entries. `undefined` (remove the setting) only when nothing below would
 * show through.
 */
export function listForScope(desired: readonly string[], lower: unknown): string[] | undefined {
  if (desired.length > 0) return [...desired];
  return Array.isArray(lower) && lower.length > 0 ? [] : undefined;
}

/**
 * The `packOverrides` value to write to one settings scope so that the
 * effective value becomes `desired`. VS Code deep-merges objects across
 * scopes and replaces arrays, so a pack switch that `lower` still holds is
 * masked with an explicit empty list.
 */
export function packOverridesForScope(
  desired: Readonly<Record<string, PackOverride>> | undefined,
  lower: unknown,
): Record<string, PackOverride> | undefined {
  const below = normalizePackOverrides(lower);
  const wanted = desired ?? {};
  const result: Record<string, PackOverride> = {};
  for (const pack of new Set([...Object.keys(wanted), ...Object.keys(below)])) {
    const disabledVendors = listForScope(wanted[pack]?.disabledVendors ?? [], below[pack]?.disabledVendors);
    const disabledCategories = listForScope(wanted[pack]?.disabledCategories ?? [], below[pack]?.disabledCategories);
    if (disabledVendors === undefined && disabledCategories === undefined) continue;
    result[pack] = {
      ...(disabledVendors !== undefined ? { disabledVendors } : {}),
      ...(disabledCategories !== undefined ? { disabledCategories } : {}),
    };
  }
  return Object.keys(result).length > 0 ? result : undefined;
}

/**
 * A disabled-rules setting value after adding (`disable`) or removing the
 * given ids. Joined entries ("R1,R2") are split, entries trimmed and
 * duplicates dropped.
 */
export function updateDisabledRules(current: readonly string[], ruleIds: readonly string[], disable: boolean): string[] {
  const result: string[] = [];
  for (const id of parseCommaSeparated(current)) {
    if (!result.includes(id)) result.push(id);
  }
  if (disable) {
    for (const id of ruleIds) {
      if (!result.includes(id)) result.push(id);
    }
    return result;
  }
  const remove = new Set(ruleIds);
  return result.filter((id) => !remove.has(id));
}
