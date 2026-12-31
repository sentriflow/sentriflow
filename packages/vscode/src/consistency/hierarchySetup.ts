import * as vscode from 'vscode';
import {
  compileHierarchy, ConsistencyPolicyError, consistencyVendors, groupPeers, isConsistencyVendor,
  validGroupLabel, type ConsistencyDevice, type HierarchyMember, type HierarchyRule,
  type PeerMember, type PeerPolicy,
} from '@sentriflow/core';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { isLocalReportFile, ReportWriteError, writeReport } from '../utils/writeReport';
import { pickPeerInventory, requirePolicyFiles, scopeLabel } from './policyImport';

type Assignment = 'layout' | 'inventory' | 'current' | 'folders' | 'hostname' | 'single' | 'template';
type Capture = Pick<HierarchyMember, 'path' | 'vendor'>;

function eligible(devices: readonly ConsistencyDevice[]): Capture[] {
  const captures: Capture[] = [];
  const paths = new Set<string>();
  for (const device of devices) {
    if (device.excluded || device.conflictingVendor || !device.profile || !isConsistencyVendor(device.vendor)) continue;
    if (!device.path || paths.has(device.path)) {
      throw new ConsistencyPolicyError('Choose a single capture root with a unique relative path for every device.');
    }
    paths.add(device.path);
    captures.push({vendor: device.vendor, path: device.path});
  }
  if (!captures.length) throw new ConsistencyPolicyError('Choose a selection with eligible local captures.');
  return captures;
}

/** Match before copying labels. A typo or an extra inventory row must never silently change scope. */
export function assignHierarchy(
  devices: readonly ConsistencyDevice[], assignment: Exclude<Assignment, 'template'>, inventory?: PeerMember[],
): HierarchyMember[] {
  const captures = eligible(devices);
  if (assignment === 'hostname') {
    const available = devices.filter(device => !device.conflictingVendor);
    const roles = groupPeers(available, {by:'role'});
    inventory = groupPeers(available, {by:'site'}).flatMap(({path, group}, index) =>
      path && group && roles[index]?.group ? [{path, site:group, role:roles[index].group}] : []);
  }
  const labels = new Map(inventory?.map(row => [row.path, row]));
  if (assignment !== 'folders' && (labels.size !== captures.length || inventory?.length !== labels.size)) {
    throw new ConsistencyPolicyError(assignment === 'hostname'
      ? 'Each hostname must match site-role-number. Use an inventory for mixed names.'
      : 'Provide one inventory row for each eligible capture. Check paths and the selected root.');
  }
  return captures.map(({vendor, path}) => {
    const parts = path.split('/');
    const {site, role} = assignment === 'folders' && parts.length === 3
      ? {site:parts[0], role:parts[1]} : labels.get(path) ?? {};
    if (!validGroupLabel(site) || !validGroupLabel(role)) {
      throw new ConsistencyPolicyError(assignment === 'folders'
        ? 'Each capture must be directly under site/role/. Select the parent of the site folders or configure a repository layout.'
        : 'Check the exact relative paths and provide both site and role for every eligible capture.');
    }
    return { vendor, path, site, role };
  });
}

/** A peer label is not necessarily a role. Keep each override on exactly its original devices. */
export function migrateExpectations(
  devices: readonly ConsistencyDevice[], members: HierarchyMember[], previous: PeerPolicy,
): HierarchyRule[] | undefined {
  if (previous.version === 3) return;
  const rules: HierarchyRule[] = [];
  const assignments = new Map(groupPeers(devices, previous.grouping).map(d => [d.path, d]));
  const byGroup = new Map<string, HierarchyMember[]>();
  const vendors = new Set(members.map(member => member.vendor));
  for (const member of members) {
    const device = assignments.get(member.path);
    if (!device || device.excluded || !device.group) return;
    const key = JSON.stringify([member.vendor, device.group]);
    const list = byGroup.get(key) ?? [];
    list.push(member);
    byGroup.set(key, list);
  }
  for (const [vendor, platform] of Object.entries(previous.platforms)) {
    if (!isConsistencyVendor(vendor) || !vendors.has(vendor)) return;
    if (Object.keys(platform.expected).length) rules.push({vendor, expected:platform.expected});
    for (const [group, expected] of Object.entries(platform.groups)) {
      const targets = byGroup.get(JSON.stringify([vendor, group]));
      if (!targets) return;
      for (const member of targets) rules.push({...member, expected});
    }
  }
  return rules;
}

async function template(
  captures: Capture[], existing: PeerMember[] | undefined, validate: () => void,
) {
  const known = new Map(existing?.map(member => [member.path, member]));
  const devices = captures.map(({path}) => ({
    path, site: known.get(path)?.site ?? '', role: known.get(path)?.role ?? '',
  }));
  const file = await vscode.window.showSaveDialog({
    title: 'SentriFlow: Save hierarchy inventory template', filters: { 'JSON inventory': ['json'] },
  });
  if (!file) return;
  if (!isLocalReportFile(file) || !file.fsPath.toLowerCase().endsWith('.json')) {
    throw new ConsistencyPolicyError('Choose a new local JSON file outside the capture folder.');
  }
  try {
    await writeReport(file.fsPath, JSON.stringify({devices}, null, 2) + '\n', validate);
  } catch (error) {
    if (error instanceof ConsistencyPolicyError) throw error;
    throw new ConsistencyPolicyError(error instanceof ReportWriteError && error.reason === 'exists'
      ? 'That file already exists. Choose a new filename.' : 'Could not save the inventory template.');
  }
  void vscode.window.showInformationMessage('SentriFlow: Fill in site and role for each path, then use New hierarchy… and Load inventory….');
}

export async function configureHierarchy(snapshot: ConsistencySnapshot, previous: PeerPolicy, current: () => boolean) {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!current()) throw new ConsistencyPolicyError('The review changed. Reload the policy editor.');
  };
  validate();
  const devices = snapshot.devices ?? [];
  const captures = eligible(devices);
  const existing = previous.grouping.members;
  const mapped = new Map(snapshot.layout?.members.map(member => [member.path,member]));
  const fromLayout = captures.flatMap(({path}) => {
    const member = mapped.get(path);
    return member?.site && member.role ? [member] : [];
  });
  const options: (vscode.QuickPickItem & {assignment: Assignment})[] = [
    {assignment:'inventory', label:'Load inventory…', detail:'Use path, site and role from a local JSON inventory.'},
    {assignment:'folders', label:'Use site and role folders', detail:'Read the first two folders in site/role/device.cfg.'},
    {assignment:'hostname', label:'Use site and role from hostnames', detail:'Every hostname must follow site-role-number.'},
    {assignment:'single', label:'Assign one site and role…', detail:'Use the same site and role for every eligible device.'},
    {assignment:'template', label:'Save inventory template…', detail:'Create an editable list of capture paths. Keep the current review.'},
  ];
  if (existing?.length && existing.every(member => member.site && member.role)) {
    options.unshift({assignment:'current', label:'Reuse current inventory', detail:'Keep the site and role assignments in this review.'});
  }
  if (fromLayout.length === captures.length) {
    options.unshift({assignment:'layout', label:'Use repository layout', detail:'Use mapped site and role for every eligible capture.'});
  }
  const choice = await vscode.window.showQuickPick(options, {
    title:'SentriFlow: New policy hierarchy', placeHolder: `Assign sites and roles for ${captures.length} eligible devices`,
  });
  if (!choice) return;
  validate();
  const {assignment} = choice;
  if (assignment === 'template') {
    await template(captures, existing, validate);
    return;
  }
  let inventory: PeerMember[] | undefined;
  if (assignment === 'layout') inventory = fromLayout;
  else if (assignment === 'inventory') {
    inventory = await pickPeerInventory(snapshot.scope);
    if (!inventory) return;
  } else if (assignment === 'current') inventory = existing;
  else if (assignment === 'single') {
    const ask = (name: string) => vscode.window.showInputBox({
      title: `SentriFlow: Assign ${name}`, prompt: 'Enter the ' + name + ' for every eligible device.',
      validateInput: value => validGroupLabel(value) ? undefined : 'Enter a valid label without leading or trailing spaces.',
    });
    const site = await ask('site');
    if (!site) return;
    const role = await ask('role');
    if (!role) return;
    inventory = captures.map(({path}) => ({path, site, role}));
  }
  validate();
  const members = assignHierarchy(devices, assignment, inventory);
  const choices = !!Object.keys(previous.platforms).length;
  const rules = choices ? migrateExpectations(devices, members, previous) : [];
  const counts = new Map<string, number>();
  for (const {vendor, site, role} of members) {
    const label = [consistencyVendors[vendor], site, role].join(' → ');
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  const detail = [
    scopeLabel(snapshot.scope) + ' · ' + members.length + ' eligible · ' + (devices.length - members.length) + ' excluded',
    [...counts].slice(0, 8).map(([label, count]) => label + ' (' + count + ')').join('\n'),
    counts.size > 8 ? 'Review all ' + counts.size + ' assignments in the editor.' : '',
    choices ? rules
      ? 'Keep approved settings as vendor defaults and existing group overrides as device exceptions, or start blank.'
      : 'Some previous targets cannot be mapped. Starting blank will remove ALL previous requirements if you apply the draft.' : '',
    'Review your draft before applying. Your current policy and peer comparisons stay in place while you edit. Applying updates this review only.',
  ].filter(Boolean).join('\n\n');
  const keep = 'Keep requirements';
  const start = choices ? 'Start blank' : 'Create hierarchy';
  const answer = await vscode.window.showInformationMessage(
    'SentriFlow: Review hierarchy membership', {modal:true, detail}, ...(choices && rules ? [keep, start] : [start]));
  if (!answer) return;
  validate();
  const baseline = compileHierarchy({version:3, members, rules:rules ?? []});
  const initial = answer === keep || !rules?.length ? baseline : compileHierarchy({version:3, members, rules:[]});
  return {baseline, initial, unmapped: !rules};
}
