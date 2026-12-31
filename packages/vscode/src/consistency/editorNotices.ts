import {
  analyzeNoticeVariants, effectivePeerExpected, hierarchySelector, isNoticeDimension, noticeModeFor,
  type ConsistencyCheck, type ConsistencyProfile, type NoticeDimension,
} from '@sentriflow/core';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { editHierarchyState, includesSelector } from './editorHierarchy';
import type { EditorNotice, EditorPolicy, EditorTarget } from './editorTypes';

/** Aggregate by the chosen scope, independently of narrower overrides and preview device.
 * Recompute from profiles so differently normalized child groups never cast incompatible votes.
 */
export function noticeSelection(snapshot: ConsistencySnapshot, document: EditorPolicy, target: EditorTarget):
  {notice: EditorNotice; check: ConsistencyCheck} | undefined {
  const {dimension, vendor, group, hierarchyScope} = target;
  if (!isNoticeDimension(dimension)) return;
  let expected: string[] | undefined;
  let selected = (v: string, g: string) => v === vendor && (target.scope === 'platform' || g === group);
  if (document.version === 3) {
    const member = document.members.find(m => m.vendor === vendor && m.path === group);
    const state = editHierarchyState(document, target);
    if (!member || !hierarchyScope || !state) return;
    const selector = hierarchySelector(member, hierarchyScope);
    const paths = new Map(document.members.filter(m => includesSelector(m, selector)).map(m => [m.path, m.vendor]));
    selected = (v,g) => paths.get(g) === v;
    expected = state.blocked ? state.inherited : state.declared ?? state.inherited;
  } else if (document.version === 1) expected = document.expected[dimension];
  else expected = target.scope === 'platform' ? document.platforms[vendor]?.expected[dimension]
    : effectivePeerExpected(document, vendor, group)[dimension];
  const groups = snapshot.report.groups.filter(g => selected(g.vendor, g.group));
  const fallback = groups.find(g => g.vendor === vendor && g.group === group)?.checks.find(c => c.dimension === dimension);
  const mode = expected ? noticeModeFor(expected[0] ?? '') ?? 'exact' : fallback?.noticeMode ?? 'exact';
  const ids = new Set<string>();
  for (const item of groups) {
    // Every check covers every group member, including captures without a reliable observation.
    const check = item.checks[0];
    if (!check) continue;
    for (const variant of check.variants) for (const device of variant.devices) ids.add(device.deviceId);
    for (const id of check.unknown) ids.add(id);
  }
  const peers: {deviceId:string; profile:ConsistencyProfile}[] = [];
  for (const device of snapshot.devices ?? []) {
    if (ids.has(device.deviceId) && device.profile && !device.excluded) peers.push({deviceId:device.deviceId, profile:device.profile});
  }
  const check = analyzeNoticeVariants(peers, dimension, mode);
  const variants = check.variants.map(({values,devices},index) => {
    const id = devices[0]!.deviceId;
    return {fingerprint:values[0], count:devices.length, index, majority:index === 0 && !!check.majority, source:snapshot.sources.get(id)?.hostname ?? id};
  });
  return {check, notice:{expected:expected?.[0], mode, variants, unassessed:check.unknown.length}};
}

export function visibleNotice(document: EditorPolicy, target: EditorTarget, dimension: NoticeDimension, key: string) {
  if (document.version === 1) return document.expected[dimension]?.[0] === key;
  if (document.version === 3) {
    return editHierarchyState(document, {...target, dimension})?.layers.some(layer => layer.values?.[0] === key);
  }
  return document.platforms[target.vendor]?.expected[dimension]?.[0] === key ||
    effectivePeerExpected(document, target.vendor, target.group)[dimension]?.[0] === key;
}
