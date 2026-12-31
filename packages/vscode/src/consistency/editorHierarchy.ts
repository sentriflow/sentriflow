import { retainTemplates } from './policyTemplates';
import {
  compileHierarchy, consistencyDimensions, ConsistencyPolicyError, consistencyVendors, hierarchyLayerResolver, hierarchyOrder, hierarchySelector,
  type HierarchyPolicy, type HierarchyRule, type HierarchyScope,
} from '@sentriflow/core';
import type { EditorHierarchy, EditorSetting, EditorTarget } from './editorTypes';

export const editorScopes = ['global', 'vendor', 'site', 'role', 'device'] as const;
export const editorScopeNames = { global: 'Global', vendor: 'Vendor', site: 'Site', role: 'Role', device: 'Device' };

type Selector = Omit<HierarchyRule, 'expected'>;

export function hierarchyScope({path, role, site, vendor}: Selector): HierarchyScope {
  return path !== undefined ? 'device' : role !== undefined ? 'role' : site !== undefined ? 'site' : vendor !== undefined ? 'vendor' : 'global';
}

export function hierarchyLabel(selector: Selector): string {
  return [editorScopeNames[hierarchyScope(selector)], selector.vendor && consistencyVendors[selector.vendor],
    selector.site, selector.role, selector.path].filter(Boolean).join(' · ');
}

export function hierarchyKey({vendor, site, role, path}: Selector): string {
  return JSON.stringify([vendor, site, role, path]);
}

export function includesSelector(member: Selector, selector: Selector): boolean {
  return (selector.vendor === undefined || selector.vendor === member.vendor)
    && (selector.site === undefined || selector.site === member.site)
    && (selector.role === undefined || selector.role === member.role)
    && (selector.path === undefined || selector.path === member.path);
}

export function hierarchySettings(document: HierarchyPolicy, target: Pick<EditorTarget, 'vendor' | 'hierarchyScope'>) {
  const choices = consistencyDimensions(target.vendor);
  if (target.hierarchyScope !== 'global') return choices;
  const vendors = new Set(document.members.map(({vendor}) => vendor));
  return choices.filter(dimension => [...vendors].every(vendor => consistencyDimensions(vendor).includes(dimension)));
}

export function editHierarchyState(document: HierarchyPolicy, target: EditorTarget): EditorHierarchy | undefined {
  const member = document.members.find(({vendor, path}) => vendor === target.vendor && path === target.group);
  if (!member || !target.hierarchyScope) return;
  const { dimension } = target;
  const resolve = hierarchyLayerResolver(document);
  const order = hierarchyOrder(document);
  const layers = resolve(member).map(({scope, expected, blocked, enforced}) => ({
    scope, label: hierarchyLabel(hierarchySelector(member, scope)),
    values: expected[dimension] ?? blocked?.[dimension],
    blocked: blocked?.[dimension] !== undefined, enforced: !!enforced?.includes(dimension),
  }));
  const active = (layer: typeof layers[number]) => !layer.blocked && layer.values !== undefined;
  const source = layers.findLast(active)?.scope;
  const selected = order.indexOf(target.hierarchyScope);
  const selector = hierarchySelector(member, target.hierarchyScope);
  const enforced = layers[selected]!.enforced;
  let affected = 0;
  let overridden = 0;
  let blocked = 0;
  let blockedBy: HierarchyScope | undefined;
  let protectedOverride = false;
  const parents = new Set<string>();
  for (const entry of document.members) {
    if (!consistencyDimensions(entry.vendor).includes(dimension) || !includesSelector(entry, selector)) continue;
    const path = resolve(entry);
    const parent = path.slice(0, selected).findLast(layer => layer.expected[dimension] !== undefined);
    parents.add(JSON.stringify([parent?.scope, parent?.expected[dimension], parent?.enforced?.includes(dimension) ?? false]));
    const later = path.slice(selected + 1);
    if (later.some(layer => layer.enforced?.includes(dimension))) protectedOverride = true;
    if (parent?.enforced?.includes(dimension)) {
      blocked++;
      blockedBy = parent.scope;
    } else if (later.some(layer => layer.expected[dimension] !== undefined)) overridden++;
    else affected++;
  }
  // When Site wins, removing its rule to change one Role would affect other roles.
  // Never let a bulk inheritance edit cross its selector or silently drop a lock.
  const canInheritBelow = !blocked && !protectedOverride && !enforced &&
    !(document.precedence === 'site-wins' && target.hierarchyScope === 'role');
  return {
    layers, source, affected, overridden, blocked, blockedBy, canInheritBelow, varied: parents.size > 1,
    enforced, precedence:document.precedence ?? 'role-wins',
    settings: hierarchySettings(document, target), declared: layers[selected]?.values,
    inherited: parents.size > 1 ? undefined : layers.slice(0, selected).findLast(active)?.values,
  };
}

/** Plan a single undoable edit. Remove every narrower declaration of this
 * setting, including ones currently hidden by an even narrower override. */
export function inheritBelow(document: HierarchyPolicy, target: EditorTarget) {
  const {dimension, hierarchyScope: scope} = target;
  const member = document.members.find(entry => entry.vendor === target.vendor && entry.path === target.group);
  const state = editHierarchyState(document, target);
  if (!member || !scope || scope === 'device' || !state?.settings.includes(dimension) || state.declared === undefined) {
    throw new ConsistencyPolicyError('Set a supported requirement at Global, Vendor, Site or Role scope first.');
  }
  if (!state.overridden) throw new ConsistencyPolicyError('No narrower overrides for this setting.');
  if (!state.canInheritBelow) throw new ConsistencyPolicyError('Review the precedence and enforced settings before removing overrides.');
  const order = hierarchyOrder(document);
  const selector = hierarchySelector(member, scope);
  let removed = 0;
  const rules = document.rules.flatMap(rule => {
    if (rule.expected[dimension] === undefined || order.indexOf(hierarchyScope(rule)) <= order.indexOf(scope) || !includesSelector(rule, selector)) return [rule];
    const expected = {...rule.expected};
    delete expected[dimension];
    removed++;
    return Object.keys(expected).length ? [{...rule, expected}] : [];
  });
  return {
    next: retainTemplates(compileHierarchy({version:3, members:document.members, rules, ...(document.precedence && {precedence:document.precedence})}), document.noticeTemplates),
    removed, devices:state.overridden, label:hierarchyLabel(selector), values:state.declared,
  };
}

export function inheritedFor(
  document: HierarchyPolicy, selector: Selector, dimension: EditorSetting,
) {
  const scope = hierarchyOrder(document).indexOf(hierarchyScope(selector));
  const member = document.members.find(entry => includesSelector(entry, selector) && consistencyDimensions(entry.vendor).includes(dimension));
  if (!member) return;
  // Different roles at a site can have different fallback values.
  if (document.precedence === 'site-wins' && hierarchyScope(selector) === 'site') return;
  const inherited = hierarchyLayerResolver(document)(member).slice(0, scope).findLast(layer => layer.expected[dimension] !== undefined);
  return inherited && {inherited: inherited.expected[dimension], inheritedScope: inherited.scope};
}
