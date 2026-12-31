import {
  consistencyDimensions, hierarchyLayerResolver, hierarchySelector, normalizePolicyRows, sameConsistencyValues,
  type ConsistencyVendor, type HierarchyPolicy, type HierarchyScope,
} from '@sentriflow/core';
import {hierarchyKey, hierarchyLabel, hierarchySettings} from './editorHierarchy';
import type {EditorSetting, EditorTarget} from './editorTypes';

/** A peer group need not coincide with a Site or Role. Offer only selectors
 * represented in this peer, but count their impact across the full inventory. */
export function proposalScopes(
  policy: HierarchyPolicy, vendor: ConsistencyVendor, dimension: EditorSetting, paths: readonly string[], values: string[],
) {
  const peer = new Set(paths);
  // A shared setting can still use platform-specific syntax, such as AAA methods.
  const global = hierarchySettings(policy, {vendor,hierarchyScope:'global'}).includes(dimension) &&
    [...new Set(policy.members.map(member => member.vendor))].every(platform => {
      if (platform === vendor) return true;
      try { return sameConsistencyValues(normalizePolicyRows(platform,dimension,values),values); }
      catch { return false; }
    });
  const resolve = hierarchyLayerResolver(policy);
  const choices = new Map<string, {
    label: string; target?: EditorTarget; members: number; affected: number; outside: number;
  }>();
  for (const member of policy.members) {
    if (!consistencyDimensions(member.vendor).includes(dimension)) continue;
    const inside = member.vendor === vendor && peer.has(member.path);
    if (!inside && member.vendor !== vendor && !global) continue;
    const layers = resolve(member);
    const lock = layers.findIndex(layer => layer.enforced?.includes(dimension));
    const winner = layers.findLastIndex(layer => layer.expected[dimension] !== undefined);
    for (const [index, {scope}] of layers.entries()) {
      if (scope === 'global' ? !global : member.vendor !== vendor) continue;
      if (!inside && scope === 'device') continue;
      const selector = hierarchySelector(member,scope);
      const key = hierarchyKey(selector);
      let choice = choices.get(key);
      if (!choice) {
        choice = {label:hierarchyLabel(selector), members:0, affected:0, outside:0};
        choices.set(key,choice);
      }
      choice.members++;
      if ((lock >= 0 && lock < index) || winner > index) continue;
      choice.affected++;
      if (!inside) choice.outside++;
      else choice.target ??= {vendor,group:member.path,dimension,scope:'group',hierarchyScope:scope};
    }
  }
  const order: HierarchyScope[] = ['site','role','vendor','global','device'];
  return [...choices.values()].flatMap(({label,target,members,affected,outside}) => {
    if (!target) return [];
    const detail = [members === 1 ? '1 inventory device would use this requirement'
      : affected + ' of ' + members + ' inventory devices would use this requirement'];
    if (outside) detail.push(outside + ' outside this peer group');
    return [{label, target, detail:detail.join(' · ')}];
  }).sort((a,b) => order.indexOf(a.target.hierarchyScope!) - order.indexOf(b.target.hierarchyScope!) ||
    a.label.localeCompare(b.label));
}
