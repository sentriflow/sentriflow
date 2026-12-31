import { collectFilesToScan } from '../services/explorerFiles';
import { readLocalFile } from './readLocalFile';
import * as vscode from 'vscode';
import {
  ConsistencyPolicyError, consistencyVendors, isConsistencyVendor,
  type ConsistencyGroup, type ConsistencyVendor, type HierarchyScope,
} from '@sentriflow/core';
import { captureStamp, fingerprint, type ConsistencySnapshot } from '../commands/checkConsistency';
import { MAX_FILE_SIZE } from '../utils/helpers';
import { isLocalReportFile } from '../utils/writeReport';
import { editorScopes, hierarchySettings } from './editorHierarchy';
import { settingsFor, type EditorPolicy, type EditorTarget } from './editorTypes';

export interface EditorLocation {
  inspect?: boolean;
  vendor?: ConsistencyVendor;
  group?: string;
  dimension?: string;
  scope?: 'group' | 'platform';
  deviceId?: string;
  hierarchyScope?: HierarchyScope;
}

export function settingAtCapture(snapshot: ConsistencySnapshot, uri: vscode.Uri, line?: number, text?: string): EditorLocation | undefined {
  const found = Array.from(snapshot.sources).find(([, source]) => source.uri.toString() === uri.toString());
  if (!found) return;
  const [deviceId, source] = found;
  if (text !== undefined && fingerprint(text) !== source.fingerprint) throw staleSource();
  for (const { vendor, group, checks } of snapshot.report.groups) {
    if (!isConsistencyVendor(vendor)) continue;
    let member = false;
    for (const dimension of settingsFor(vendor)) {
      const check = checks.find(check => check.dimension === dimension);
      if (!check) continue;
      if (line && check.vtyIssues?.some(issue => issue.deviceId === deviceId && issue.lines.includes(line))) {
        return {vendor, group, dimension, deviceId};
      }
      const entry = check.unassessed.find(row => row.deviceId === deviceId)
        ?? check.variants.find(variant => variant.devices.some(row => row.deviceId === deviceId))
          ?.devices.find(row => row.deviceId === deviceId);
      if (!entry) continue;
      member = true;
      if (line && entry.lines.includes(line)) return {vendor, group, dimension, deviceId};
    }
    if (member) return {vendor, group, deviceId};
  }
  return;
}

export function editorGroups(groups: ConsistencyGroup[], doc: EditorPolicy, snapshot?: ConsistencySnapshot) {
  if (doc.version === 3) {
    const counts = new Map(groups.map(({vendor, group, devices}) => [JSON.stringify([vendor, group]), devices]));
    const hostnames = new Map(snapshot?.devices?.map(({path, deviceId, profile}) =>
      [path, snapshot.sources.get(deviceId)?.hostname ?? profile?.hostname]));
    return doc.members.map(({vendor, site, role, path}) => ({
      vendor, site, role, group: path, count: counts.get(JSON.stringify([vendor, path])) ?? 0,
      hostname: hostnames.get(path), label: [consistencyVendors[vendor], site, role, path].join(' · '),
    }));
  }
  return groups.flatMap(({vendor, group, devices}) => {
    if (!isConsistencyVendor(vendor) || (doc.version === 1 && doc.vendor !== vendor)) return [];
    const label = consistencyVendors[vendor] + (doc.version === 2 && doc.grouping.by !== 'platform' ? ' · ' + group : '');
    return [{vendor, group, count: devices, label}];
  });
}

export function editorTarget(snapshot: ConsistencySnapshot, doc: EditorPolicy, location: EditorLocation): EditorTarget {
  const options = editorGroups(snapshot.report.groups, doc);
  const path = doc.version === 3 && location.deviceId
    ? snapshot.devices?.find(({deviceId}) => deviceId === location.deviceId)?.path : undefined;
  const requestedGroup = path ?? location.group;
  const matching = options.filter(item => (!location.vendor || item.vendor === location.vendor)
    && (requestedGroup === undefined || item.group === requestedGroup));
  const selected = matching.find(item => item.count > 0) ?? matching[0];
  if (!selected) throw new ConsistencyPolicyError('Choose a group with eligible captures in this review.');
  const scope = doc.version === 1 || location.scope === 'platform' ? 'platform' : 'group';
  const hierarchyScope = doc.version === 3 ? location.hierarchyScope ?? (location.deviceId || location.group !== undefined || location.dimension ? 'device' : 'global') : undefined;
  if (hierarchyScope !== undefined && !editorScopes.includes(hierarchyScope)) throw new ConsistencyPolicyError('Choose a hierarchy scope.');
  const choices = doc.version === 3 ? hierarchySettings(doc, {vendor: selected.vendor, hierarchyScope}) : settingsFor(selected.vendor);
  const dimension = choices.find(key => key === location.dimension) ?? choices[0] ?? 'ntp';
  if (location.dimension && dimension !== location.dimension) {
    throw new ConsistencyPolicyError(doc.version === 3 ? 'Choose a setting supported at this scope.'
      : 'Choose a setting supported by this platform.');
  }
  return {vendor: selected.vendor, group: selected.group, dimension, scope, ...(hierarchyScope && {hierarchyScope})};
}

export function reloadHierarchyTarget(snapshot: ConsistencySnapshot, doc: EditorPolicy, prior: EditorTarget, old: EditorPolicy) {
  if (doc.version !== 3) return {location: {}, moved: true};
  const options = editorGroups(snapshot.report.groups, doc);
  const previous = options.find(option => option.vendor === prior.vendor && option.group === prior.group);
  const previousMember = old.version === 3 && old.members.find(member => member.vendor === prior.vendor && member.path === prior.group);
  const sameAssignment = previousMember && doc.members.some(member => member.vendor === prior.vendor && member.path === prior.group &&
    member.site === previousMember.site && member.role === previousMember.role);
  if (previous && sameAssignment && prior.hierarchyScope && hierarchySettings(doc, prior).includes(prior.dimension)) {
    return {location: prior, moved: false};
  }
  const replacement = previous ?? options.find(option => option.vendor === prior.vendor && option.count)
    ?? options.find(option => option.count) ?? options[0];
  if (!replacement) return {location: {}, moved: true};
  const {vendor, group} = replacement;
  const dimension = settingsFor(vendor).includes(prior.dimension) ? prior.dimension : undefined;
  return {location: {vendor, group, dimension, hierarchyScope: 'device' as const}, moved: true};
}

function staleSource() {
  return new ConsistencyPolicyError('A capture differs from the review. Save or revert edits, refresh captures and reopen the policy editor.');
}

/** Check disk only when committing a draft. Keystrokes use the cached, immutable scan. */
export async function validateCaptures(snapshot: ConsistencySnapshot, current: () => boolean) {
  const remaining = snapshot.sources.values();
  const verify = async () => {
    for (const source of remaining) {
      if (!current() || !isLocalReportFile(source.uri)) throw staleSource();
      const data = await readLocalFile(source.uri.fsPath, MAX_FILE_SIZE * 4, () => {
        if (!current()) throw staleSource();
      }, 'A capture is no longer available.');
      if (fingerprint(new TextDecoder('utf-8', {fatal: true}).decode(data)) !== source.fingerprint) throw staleSource();
    }
  };
  try {
    if (snapshot.discovered) {
      const token = new vscode.CancellationTokenSource();
      try {
        const {files, layout} = await collectFilesToScan(snapshot.scope, token.token);
        if (JSON.stringify(layout?.layout) !== JSON.stringify(snapshot.layout?.config) ||
            (layout && layout.root !== snapshot.layoutRoot)) throw staleSource();
        const discovered = snapshot.discovered;
        if (files.length !== discovered.size || files.some(file => !discovered.has(file.toString()))) throw staleSource();
        // An excluded capture can become eligible without changing its filename.
        const eligible = new Set(Array.from(snapshot.sources.values(), source => source.uri.toString()));
        for (const file of files) {
          if (eligible.has(file.toString())) continue;
          const stamp = await vscode.workspace.fs.stat(file).then(captureStamp, () => undefined);
          if (!current() || discovered.get(file.toString()) !== stamp) throw staleSource();
        }
      } finally { token.dispose(); }
    }
    await Promise.all(Array.from({length: 4}, verify));
    const openDocuments = new Map(vscode.workspace.textDocuments.map(doc => [doc.uri.toString(), doc]));
    for (const source of snapshot.sources.values()) {
      const doc = openDocuments.get(source.uri.toString());
      if (doc && fingerprint(doc.getText()) !== source.fingerprint) throw staleSource();
    }
  } catch { throw staleSource(); }
}
