import {
  analyzeConsistency, analyzePeerPolicy, consistencyDimensions, effectivePeerExpected, hierarchyLayers, isConsistencyVendor, isNoticeDimension,
  noticeModeFor, type ConsistencyDevice, type ConsistencyGroup, type ConsistencyPolicy, type ConsistencyReport,
  type NoticeModes, type PeerPolicy, type PolicyImpactRow,
} from '@sentriflow/core';
import type { EditorOverview, EditorPolicy, EditorSetting, EditorTarget } from './editorTypes';

type Expected = ConsistencyPolicy['expected'];

export function groupExpected(document: EditorPolicy, {vendor, group}: ConsistencyGroup): Expected {
  if (document.version === 1) return document.vendor === vendor ? document.expected : {};
  return isConsistencyVendor(vendor) ? effectivePeerExpected(document, vendor, group) : {};
}

/** Banner variants in a report contain only the currently active fingerprints.
 * Rebuild from the in-memory profiles when the draft changes the comparison mode.
 * For settings without requirements retain the user's advisory comparisons.
 */
export function editorReport(
  report: ConsistencyReport, document: EditorPolicy, devices?: readonly ConsistencyDevice[],
): ConsistencyReport {
  if (!devices) return report;
  const modes = new Map<string, NoticeModes>();
  let changed = false;
  for (const group of report.groups) {
    const expected = groupExpected(document, group);
    const selected: NoticeModes = {};
    for (const {dimension, noticeMode} of group.checks) {
      if (!isNoticeDimension(dimension)) continue;
      const values = expected[dimension];
      const mode = values?.[0] ? noticeModeFor(values[0]) : values ? 'exact' : noticeMode;
      selected[dimension] = mode;
      if (mode !== noticeMode) changed = true;
    }
    modes.set(JSON.stringify([group.vendor, group.group]), selected);
  }
  if (!changed) return report;
  const preferences = (vendor: string, group: string) => modes.get(JSON.stringify([vendor, group]));
  return document.version !== 1 ? analyzePeerPolicy(devices, document, preferences) : analyzeConsistency(devices, preferences);
}

/** A second evaluation of just this requirement keeps device-level decisions,
 * inheritance, gaps and missing checks on the same path as the CLI gate.
 */
export function selectedRequirement(report: ConsistencyReport, document: EditorPolicy, dimension: EditorSetting) {
  const groups = report.groups.filter(group => consistencyDimensions(group.vendor).includes(dimension));
  const selectedReport = groups.length === report.groups.length ? report : { ...report, groups };
  const only = (expected: Expected): Expected => expected[dimension] ? { [dimension]: expected[dimension] } : {};
  if (document.version === 1) {
    return { report: selectedReport, document: { version: document.version, vendor: document.vendor, expected: only(document.expected) } };
  }
  const platforms: PeerPolicy['platforms'] = {};
  for (const [vendor, platform] of Object.entries(document.platforms)) {
    if (!isConsistencyVendor(vendor)) continue;
    const expected = only(platform.expected);
    const overrides = Object.entries(platform.groups)
      .filter(([, settings]) => settings[dimension])
      .map(([name, settings]) => [name, only(settings)]);
    if (expected[dimension] || overrides.length) platforms[vendor] = { expected, groups: Object.fromEntries(overrides) };
  }
  const selected = {...document, platforms};
  delete selected.noticeTemplates;
  return { report: selectedReport, document: selected };
}

export function editorOverview(
  report: ConsistencyReport, document: EditorPolicy, rows: PolicyImpactRow[], target?: EditorTarget,
): EditorOverview[] {
  const group = report.groups.find(({vendor, group}) => target
    ? vendor === target.vendor && group === target.group
    : document.version !== 1 || document.vendor === vendor)
    ?? (document.version === 3 && target ? {...target, devices: 0, checks: []} : undefined);
  if (!group || !isConsistencyVendor(group.vendor)) return [];
  const expected = groupExpected(document, group);
  const platform = document.version === 2 ? document.platforms[group.vendor] : undefined;
  const overrides = platform && Object.hasOwn(platform.groups, group.group) ? platform.groups[group.group] : undefined;
  const member = document.version === 3 ? document.members.find(member => member.vendor === group.vendor && member.path === group.group) : undefined;
  const layers = document.version === 3 && member ? hierarchyLayers(document, member) : undefined;
  const counts = new Map(rows.filter(row => row.vendor === group.vendor && row.group === group.group)
    .map(row => [row.dimension, row]));
  return consistencyDimensions(group.vendor).map(dimension => {
    const values = expected[dimension];
    const row = counts.get(dimension);
    const source = layers?.findLast(layer => layer.expected[dimension] !== undefined)?.scope;
    return {
      dimension, source: overrides?.[dimension] ? 'group' : values ? 'platform' : 'unchecked',
      ...(source && {hierarchyScope: source}),
      values: values && [...values], matched: row?.matched ?? 0, mismatched: row?.mismatched ?? 0,
      unassessed: row?.unassessed ?? 0, total: group.devices,
    };
  });
}
