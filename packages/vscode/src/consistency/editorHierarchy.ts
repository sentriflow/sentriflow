import {
  consistencyDimensions, consistencyVendors, hierarchyLayers, hierarchySelector,
  type HierarchyMember, type HierarchyPolicy, type HierarchyRule, type HierarchyScope,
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

function includesMember(member: HierarchyMember, selector: Selector): boolean {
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
  const layers = hierarchyLayers(document, member).map(({scope, expected}) => ({
    scope, label: hierarchyLabel(hierarchySelector(member, scope)),
    values: expected[dimension],
  }));
  const source = layers.findLast(layer => layer.values !== undefined)?.scope;
  const selected = editorScopes.indexOf(target.hierarchyScope);
  const selector = hierarchySelector(member, target.hierarchyScope);
  const descendants = new Set(document.rules.filter(rule => rule.expected[dimension] !== undefined
    && editorScopes.indexOf(hierarchyScope(rule)) > selected).map(hierarchyKey));
  const narrower = editorScopes.slice(selected + 1);
  let affected = 0;
  let overridden = 0;
  for (const entry of document.members) {
    if (!consistencyDimensions(entry.vendor).includes(dimension) || !includesMember(entry, selector)) continue;
    if (narrower.some(scope => descendants.has(hierarchyKey(hierarchySelector(entry, scope))))) overridden++;
    else affected++;
  }
  return {
    layers, source, affected, overridden, settings: hierarchySettings(document, target), declared: layers[selected]?.values,
    inherited: layers.slice(0, selected).findLast(layer => layer.values !== undefined)?.values,
  };
}

export function inheritedFor(
  document: HierarchyPolicy, selector: Selector, dimension: EditorSetting,
) {
  const scope = editorScopes.indexOf(hierarchyScope(selector));
  const member = document.members.find(entry => includesMember(entry, selector) && consistencyDimensions(entry.vendor).includes(dimension));
  if (!member) return;
  const inherited = hierarchyLayers(document, member).slice(0, scope).findLast(layer => layer.expected[dimension] !== undefined);
  return inherited && {inherited: inherited.expected[dimension], inheritedScope: inherited.scope};
}
