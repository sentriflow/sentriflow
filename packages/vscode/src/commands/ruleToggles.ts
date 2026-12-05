/**
 * Rule Toggles
 *
 * Enable and Disable for a pack, vendor, category, framework, control or
 * rule: the Rules view menus, the command palette's Toggle Pack and Toggle
 * Vendor, Show Rule Packs and the Settings view's pack switches and "Blocked
 * packs" field all go through `enableNode` and `disableNode`, so the same
 * action writes the same settings and says the same thing wherever it starts.
 */

import * as vscode from 'vscode';
import type { IRule } from '@sentriflow/core';
import { getState } from '../state/context';
import {
  planEnable,
  readDisableSources,
  setPackSwitch,
  updatePackOverride,
  updateRuleIds,
  writeEnablePlan,
} from '../services/ruleManager';
import {
  CUSTOM_RULES_PACK,
  namesNoVendor,
  packStateOf,
  planComeBack,
  ruleState,
  sourcesAfterPlan,
  updateDisabledRules,
  vendorGroupStateOf,
} from '../services/ruleState';
import type { DisableSources, EnableRulePlan, RuleState } from '../services/ruleState';
import { rescanActiveEditor } from '../services/scanner';

/** What a toggle acts on: a Rules view item, or the same fields from a command. */
export interface ToggleTarget {
  readonly itemType: string;
  readonly label?: string;
  readonly packName?: string;
  readonly vendorId?: string;
  readonly categoryId?: string;
  readonly rule?: IRule;
  /** Framework and control nodes: the ids of the pack's rules under the node. */
  readonly groupRuleIds?: readonly string[];
}

/** Framework and control nodes: groups of rules by id, which Enable and Disable act on by rule id. */
const RULE_ID_GROUPS: ReadonlySet<string> = new Set(['framework', 'control']);

const RANK: Record<RuleState, number> = { disabled: 0, partial: 1, enabled: 2 };

/** `'a'`, `'a' and 'b'`, `'a', 'b' and 'c'`. */
export function quotedList(values: readonly string[]): string {
  const quoted = values.map((v) => `'${v}'`);
  if (quoted.length <= 1) return quoted.join('');
  return `${quoted.slice(0, -1).join(', ')} and ${quoted[quoted.length - 1] ?? ''}`;
}

/** `1 rule` / `3 rules`, with an optional word between. */
function rulesCount(count: number, word = ''): string {
  return `${count} ${word ? `${word} ` : ''}${count === 1 ? 'rule' : 'rules'}`;
}

/** How the target is named in messages. */
function describeTarget(target: ToggleTarget, packName: string): string {
  switch (target.itemType) {
    case 'pack':
      return `Pack '${packName}'`;
    case 'rule':
      return `Rule '${target.rule?.id ?? target.label ?? ''}'`;
    case 'vendor':
      return `Vendor '${target.vendorId ?? target.label ?? ''}' in pack '${packName}'`;
    case 'framework':
    case 'control':
      return `Rules related to ${target.label ?? ''}`;
    default: {
      const under = target.vendorId !== undefined ? ` under vendor '${target.vendorId}'` : '';
      return `Category '${target.categoryId ?? target.label ?? ''}'${under} in pack '${packName}'`;
    }
  }
}

/**
 * What an enable turned on, for the confirmation message: the vendor and
 * category switches turned back on, the rules disabled one by one that were
 * turned on, how many other rules come back with them (rules that were off
 * only on some vendors' files, and rules whose id another pack also provides),
 * and how many other rules stay disabled.
 */
function describeEnable(
  plan: EnableRulePlan,
  comeBack: readonly string[],
  target: ToggleTarget
): string {
  const parts: string[] = [];
  if (plan.enableVendors.length > 0) {
    parts.push(`${plan.enableVendors.length > 1 ? 'vendors' : 'vendor'} ${quotedList(plan.enableVendors)} enabled`);
  }
  if (plan.enableCategories.length > 0) {
    parts.push(`${plan.enableCategories.length > 1 ? 'categories' : 'category'} ${quotedList(plan.enableCategories)} enabled`);
  }
  if (target.itemType !== 'rule' && plan.enableRules.length > 0) {
    parts.push(`${rulesCount(plan.enableRules.length, 'individually disabled')} enabled`);
  }
  if (comeBack.length > 0) {
    parts.push(`${rulesCount(comeBack.length, 'other')} ${comeBack.length === 1 ? 'comes' : 'come'} back with it`);
  }
  if (plan.disableRules.length > 0) {
    parts.push(`${rulesCount(plan.disableRules.length, 'other')} ${plan.disableRules.length === 1 ? 'stays' : 'stay'} disabled`);
  }
  return parts.length > 0 ? ` - ${parts.join(', ')}` : '';
}

/**
 * A rule's state for a node: for `vendorId`'s files on a vendor node (or a
 * category node under one), otherwise for every vendor.
 */
function stateFor(rule: IRule, packName: string, sources: DisableSources, vendorId: string | undefined): RuleState {
  const defaultPack = getState().defaultPack.name;
  return vendorId !== undefined
    ? vendorGroupStateOf([rule], packName, defaultPack, sources, vendorId)
    : ruleState(rule, packName, defaultPack, sources);
}

/**
 * Say why `rules` that are still off cannot be turned on from here: they
 * name no vendor, their pack is switched off, or a registered pack's
 * `disables` request names them. Returns whether a reason was given.
 */
function explainStillOff(
  rules: readonly IRule[],
  packName: string,
  sources: DisableSources,
  vendorId: string | undefined
): boolean {
  const state = getState();
  const off = rules.filter((rule) => stateFor(rule, packName, sources, vendorId) !== 'enabled');
  let explained = false;

  const noVendor = off.filter(namesNoVendor);
  if (noVendor.length > 0) {
    const one = noVendor.length === 1;
    vscode.window.showWarningMessage(
      `SentriFlow: ${quotedList(noVendor.map((r) => r.id))} ${one ? 'names' : 'name'} no vendor ("vendor": []), so ${one ? 'it never runs' : 'they never run'}. Name the vendors in the custom rules file, or remove the empty list.`
    );
    explained = true;
  }
  if (sources.packsOff.has(packName)) {
    vscode.window.showWarningMessage(
      `SentriFlow: Pack '${packName}' is disabled, so its rules do not run. Enable the pack to run them.`
    );
    return true;
  }
  if (packName !== state.defaultPack.name) return explained;

  const withoutRequests: DisableSources = {
    ...sources,
    defaultRequests: { all: false, rules: new Set(), vendors: new Set() },
  };
  const requested = off.filter((rule) => stateFor(rule, packName, withoutRequests, vendorId) === 'enabled');
  if (requested.length === 0) return explained;

  // Name the packs whose own request keeps one of these rules off; a pack
  // that is turned off (blockedPacks) makes no requests
  const askers = Array.from(state.registeredPacks.values())
    .filter((pack) => {
      const d = pack.disables;
      if (!d || sources.packsOff.has(pack.name)) return false;
      const only: DisableSources = {
        ...withoutRequests,
        defaultRequests: {
          all: d.all === true,
          rules: new Set(d.rules ?? []),
          vendors: new Set<string>(d.vendors ?? []),
          vendorRuleIds: sources.defaultRequests.vendorRuleIds,
        },
      };
      return requested.some((rule) => stateFor(rule, packName, only, vendorId) !== 'enabled');
    })
    .map((pack) => pack.name);
  const one = requested.length === 1;
  vscode.window.showWarningMessage(
    `SentriFlow: ${rulesCount(requested.length, 'built-in')} ${one ? 'stays' : 'stay'} off because the rule pack ${quotedList(askers)} ${askers.length > 1 ? 'ask' : 'asks'} to disable ${one ? 'it' : 'them'}. Disable that pack to run ${one ? 'it' : 'them'}.`
  );
  return true;
}

/**
 * A pack's state as its Rules view node shows it (`packStateOf`, the same
 * call): disabled when its own switch is off, otherwise the state of its rules.
 */
export function packNodeState(packName: string): RuleState {
  const state = getState();
  return packStateOf(state.rulesTreeProvider.getPackRules(packName), packName, state.defaultPack.name, readDisableSources());
}

/**
 * Enable a pack, vendor, category, framework, control or rule. A framework
 * or control node acts on the pack's rules with its `groupRuleIds`.
 *
 * - A pack whose own switch is off: only that switch comes back on, so the
 *   pack's vendor, category and rule switches are kept (Disable then Enable
 *   is a round trip). A second Enable on a pack that is still partly
 *   disabled turns all its rules on.
 * - Otherwise the target's rules are turned fully on (a vendor node's, and a
 *   category node's under a vendor, for that vendor's files): the vendor and
 *   category switches they need come back on, their ids leave the disabled
 *   list, and other rules that were fully off and would come on through
 *   those switches are added to the disabled list, so they stay off.
 * - When nothing can come on (a registered pack's request, a switched-off
 *   pack, an empty vendor list), nothing is written and the message says why.
 */
export async function enableNode(target: ToggleTarget): Promise<void> {
  const packName = target.packName;
  if (!packName || !['pack', 'vendor', 'category', 'framework', 'control', 'rule'].includes(target.itemType)) return;

  const state = getState();
  const provider = state.rulesTreeProvider;
  const packRules = provider.getPackRules(packName);
  const groupIds = RULE_ID_GROUPS.has(target.itemType) ? new Set(target.groupRuleIds ?? []) : undefined;
  const rules =
    target.itemType === 'pack'
      ? packRules
      : groupIds !== undefined
        ? packRules.filter((rule) => groupIds.has(rule.id))
        : target.rule
          ? [target.rule]
          : provider.getNodeRules(packName, target.vendorId, target.categoryId);
  const scope = target.itemType === 'vendor' || target.itemType === 'category' ? target.vendorId : undefined;
  const what = describeTarget(target, packName);
  const are = groupIds !== undefined ? 'are' : 'is';

  const sources = readDisableSources();
  const switchOff = target.itemType === 'pack' && sources.packsOff.has(packName);
  const packOn: DisableSources = switchOff
    ? { ...sources, packsOff: new Set([...sources.packsOff].filter((p) => p !== packName)) }
    : sources;
  const plan = planEnable(packName, rules, packRules, packOn, scope);
  const best = sourcesAfterPlan(packOn, packName, plan);
  const canRise = rules.some(
    (rule) => RANK[stateFor(rule, packName, best, scope)] > RANK[stateFor(rule, packName, sources, scope)]
  );

  if (!canRise) {
    // Nothing would come on: write nothing and say why
    const allOn = rules.every((rule) => stateFor(rule, packName, sources, scope) === 'enabled');
    if (allOn) {
      vscode.window.showInformationMessage(`SentriFlow: ${what} ${are} already enabled`);
    } else if (!explainStillOff(rules, packName, best, scope)) {
      vscode.window.showInformationMessage(`SentriFlow: ${what}: nothing could be turned on`);
    }
    return;
  }

  if (switchOff) {
    const written = await setPackSwitch(packName, true);
    const after = readDisableSources();
    if (written.length === 0 || after.packsOff.has(packName)) {
      vscode.window.showWarningMessage(
        `SentriFlow: ${what} could not be turned on. Check sentriflow.blockedPacks${
          packName === state.defaultPack.name
            ? ' and sentriflow.enableDefaultRules'
            : packName === CUSTOM_RULES_PACK
              ? ' and sentriflow.customRules.enabled'
              : ''
        } in your user and workspace settings.`
      );
    } else {
      // Count the rules the pack's own switches keep off; rules kept off by
      // another pack's request or an empty vendor list are explained apart
      const withoutRequests: DisableSources = {
        ...after,
        defaultRequests: { all: false, rules: new Set(), vendors: new Set() },
      };
      const ownState = (rule: IRule): RuleState =>
        namesNoVendor(rule) ? 'enabled' : ruleState(rule, packName, state.defaultPack.name, withoutRequests);
      const ownOff = rules.filter((rule) => ownState(rule) === 'disabled').length;
      const ownPartly = rules.filter((rule) => ownState(rule) === 'partial').length;
      const unblocked =
        written.includes('blockedPacks') && (packName === state.defaultPack.name || packName === CUSTOM_RULES_PACK)
          ? ' (removed from sentriflow.blockedPacks)'
          : '';
      const keptParts = [
        ...(ownOff > 0 ? [`${rulesCount(ownOff)} off`] : []),
        ...(ownPartly > 0 ? [`${rulesCount(ownPartly)} partly off (off for some of their vendors)`] : []),
      ];
      const kept =
        keptParts.length > 0
          ? ` - its own vendor, category and rule switches keep ${keptParts.join(' and ')}; Enable the pack again to turn them on`
          : '';
      vscode.window.showInformationMessage(`SentriFlow: ${what} enabled${unblocked}${kept}`);
      explainStillOff(rules, packName, after, undefined);
    }
  } else {
    const comeBack = planComeBack(plan, rules, packName, state.defaultPack.name, packRules, sources);
    await writeEnablePlan(packName, plan);
    vscode.window.showInformationMessage(`SentriFlow: ${what} enabled${describeEnable(plan, comeBack, target)}`);
    explainStillOff(rules, packName, readDisableSources(), scope);
  }

  provider.refresh();
  rescanActiveEditor();
}

/**
 * Disable a pack, vendor, category, framework, control or rule. A pack turns
 * off its own switch; vendor and category switches are pack-wide (a vendor
 * switch applies to that vendor's files, a category switch to the whole
 * pack, also under a vendor). A framework or control node adds its rules' ids
 * to `sentriflow.disabledRules` (`customRules.disabledRules` for custom
 * rules): a framework is a view across rules, not a property of one, and a
 * rule under several controls has one entry, so it is off everywhere and its
 * other parents show partly disabled. Nothing is written, and the message
 * says so, when the switch is already off.
 */
export async function disableNode(target: ToggleTarget): Promise<void> {
  const packName = target.packName;
  if (!packName) return;
  const state = getState();

  switch (target.itemType) {
    case 'pack': {
      const changed = (await setPackSwitch(packName, false)).length > 0;
      const text = !changed
        ? `Pack '${packName}' is already disabled`
        : packName === state.defaultPack.name
          ? 'Default rules disabled'
          : packName === CUSTOM_RULES_PACK
            ? 'Custom rules disabled'
            : `Pack '${packName}' disabled`;
      vscode.window.showInformationMessage(`SentriFlow: ${text}`);
      break;
    }

    case 'vendor': {
      const vendorId = target.vendorId;
      if (!vendorId) return;
      const changed = await updatePackOverride(packName, { disableVendors: [vendorId] });
      vscode.window.showInformationMessage(
        changed
          ? `SentriFlow: Vendor '${vendorId}' in pack '${packName}' disabled (applies to ${vendorId} files)`
          : `SentriFlow: Vendor '${vendorId}' in pack '${packName}' is already disabled`
      );
      break;
    }

    case 'category': {
      const categoryId = target.categoryId;
      if (!categoryId) return;
      const changed = await updatePackOverride(packName, { disableCategories: [categoryId] });
      vscode.window.showInformationMessage(
        changed
          ? `SentriFlow: Category '${categoryId}' in pack '${packName}' disabled (applies to the whole pack, for every vendor)`
          : `SentriFlow: Category '${categoryId}' in pack '${packName}' is already disabled`
      );
      break;
    }

    case 'framework':
    case 'control': {
      const ids = target.groupRuleIds ?? [];
      if (ids.length === 0) return;
      const changed = await updateRuleIds(packName, { disable: ids });
      vscode.window.showInformationMessage(
        `SentriFlow: ${describeTarget(target, packName)} ${changed ? 'disabled' : 'are already disabled'}`
      );
      break;
    }

    case 'rule': {
      if (!target.rule) return;
      await updateRuleIds(packName, { disable: [target.rule.id] });
      break;
    }

    default:
      return;
  }

  state.rulesTreeProvider.refresh();
  rescanActiveEditor();
}

/**
 * Flip a pack as Toggle Pack does, from its state now: Enable when it shows
 * disabled, otherwise Disable (its own switch), so twice is a round trip. The
 * Settings view's pack switches use this.
 */
export async function togglePack(packName: string): Promise<void> {
  if (packNodeState(packName) === 'disabled') {
    await enableNode({ itemType: 'pack', packName });
  } else {
    await disableNode({ itemType: 'pack', packName });
  }
}

/**
 * The Settings view's "Blocked packs" field. A known pack (the built-in pack,
 * a registered pack, or custom rules while there are some) added to the list
 * is turned off and one taken off it is turned on, with the Rules view's
 * Disable and Enable on that pack. Any other name is written to
 * `sentriflow.blockedPacks` by the same pack switch, so a pack can be blocked
 * before its extension registers it.
 */
export async function setBlockedPacks(names: readonly string[]): Promise<void> {
  const state = getState();
  const config = vscode.workspace.getConfiguration('sentriflow');
  const current = updateDisabledRules(config.get<string[]>('blockedPacks', []), [], true);
  const wanted = updateDisabledRules(names, [], true);
  const known = new Set<string>([state.defaultPack.name, ...state.registeredPacks.keys()]);
  if (state.rulesTreeProvider.getPackRules(CUSTOM_RULES_PACK).length > 0) known.add(CUSTOM_RULES_PACK);

  for (const name of wanted.filter((n) => !current.includes(n))) {
    if (known.has(name)) await disableNode({ itemType: 'pack', packName: name });
    else await setPackSwitch(name, false);
  }
  for (const name of current.filter((n) => !wanted.includes(n))) {
    if (known.has(name)) await enableNode({ itemType: 'pack', packName: name });
    else await setPackSwitch(name, true);
  }
}
