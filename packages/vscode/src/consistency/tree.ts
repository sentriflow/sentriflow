import * as vscode from 'vscode';
import { editableSettings } from './editorTypes';
import type { EditorLocation } from './editorContext';
import {
  displayConsistencyValue, consistencyLabels, consistencyVendors, isConsistencyVendor,
  type ConsistencyCheck, type ConsistencyGroup, type ConsistencyReport, type ConsistencyVtyIssue,
} from '@sentriflow/core';

export interface ReviewItem extends vscode.TreeItem {
  children?: () => ReviewItem[];
  policySetting?: EditorLocation & { revision: number };
}

function branch(label: string, description: string, children: () => ReviewItem[],
  tooltip = [label, description].filter(Boolean).join('\n')): ReviewItem {
  return { label, description, tooltip, children,
    collapsibleState: vscode.TreeItemCollapsibleState.Collapsed };
}

function observedValues(check: ConsistencyCheck, values: string[], separator: string): string {
  return values.length ? values.map(value => displayConsistencyValue(check.dimension, value)).join(separator) : 'No value configured';
}

/** Build just the expanded branches, even when hundreds of devices have the same setting. */
export function reviewTree(report: ConsistencyReport, prefix: string, revision: number, hierarchical = false): ReviewItem[] {
  function capture({ deviceId, lines, reason }: { deviceId: string; lines: number[]; reason?: string },
    label = deviceId): ReviewItem {
    function jump(line?: number): vscode.Command {
      return { title: 'Open configuration', command: prefix + '.openConsistencySource',
        arguments: [{ revision, deviceId, line }] };
    }
    const detail = [lines.length ? 'Line ' + lines.join(', ') : '', reason].filter(Boolean).join(' · ');
    const item: ReviewItem = lines.length > 1
      ? branch(label, detail, () => lines.map(line => ({ label: 'Line ' + line, command: jump(line) })))
      : { label, description: detail, command: jump(lines[0]) };
    item.tooltip = [label, label === deviceId ? '' : deviceId, detail].filter(Boolean).join('\n');
    return item;
  }

  function vtyEvidence(issues: NonNullable<ConsistencyCheck['vtyIssues']>, kind: ConsistencyVtyIssue['kind'],
    label: string): ReviewItem[] {
    const devices = new Map<string, typeof issues>();
    for (const issue of issues) {
      if (issue.kind !== kind) continue;
      const deviceIssues = devices.get(issue.deviceId);
      if (deviceIssues) deviceIssues.push(issue);
      else devices.set(issue.deviceId, [issue]);
    }
    if (!devices.size) return [];
    return [branch(label + ' (' + devices.size + ')', '', () => Array.from(devices, ([deviceId, deviceIssues]) =>
      branch(deviceId, '', () => deviceIssues.map(issue => {
        const range = 'VTY ' + issue.range;
        const family = issue.family && (issue.family === 'ipv6' ? 'IPv6' : 'IPv4');
        const reference = issue.acl ? ' · ' + [family, 'ACL', issue.acl].filter(Boolean).join(' ') : '';
        return capture(issue, range + reference);
      }))))];
  }

  function setting(check: ConsistencyCheck, group: ConsistencyGroup): ReviewItem {
    const name = consistencyLabels[check.dimension];
    const vtyIssues = check.vtyIssues || [];
    const vtyDevices = new Set(vtyIssues.map(issue => issue.deviceId));
    let summary = check.majority ? check.majority.count + '/' + check.compared + ' majority'
      : check.status === 'insufficient' ? 'Too few peers' : 'No majority';
    if (hierarchical) summary = check.variants[0] ? observedValues(check, check.variants[0].values, ', ') : 'No observation';
    if (!hierarchical && check.agreement) summary += ' · ' + check.agreement + ' agreement';
    if (check.outliers.length) summary += ' · ' + check.outliers.length + ' outliers';
    if (check.unassessed.length) summary += ' · ' + check.unassessed.length + ' unassessed';
    if (vtyDevices.size) summary += ' · VTY issues on ' + vtyDevices.size + (vtyDevices.size === 1 ? ' device' : ' devices');
    const tooltip = check.majority ? [name, summary, observedValues(check, check.majority.values, '\n')].join('\n')
      : [name, summary].join('\n');
    const item = branch(name, summary, () => {
      const items = check.variants.map(({ values, devices }, index) => {
        const kind = hierarchical ? 'Observed' : check.majority ? (index === 0 ? 'Majority' : 'Outlier') : 'Variant';
        const variant = kind + ' (' + devices.length + ')';
        return branch(variant + ' · ' + observedValues(check, values, ', '), '', () => devices.map(device => capture(device)),
          [variant, observedValues(check, values, '\n')].join('\n'));
      });
      if (check.unassessed.length) {
        items.unshift(branch('Unassessed (' + check.unassessed.length + ')', '', () => check.unassessed.map(device => capture(device))));
      }
      if (check.frequencies.length) {
        items.push(branch('Individual values', String(check.frequencies.length), () =>
          check.frequencies.map(({ value, count }) => ({ label: displayConsistencyValue(check.dimension, value), description: count + '/' + check.compared }))));
      }
      items.push(...vtyEvidence(vtyIssues, 'missing', 'Missing inbound ACL'),
        ...vtyEvidence(vtyIssues, 'undefined', 'Undefined ACL'));
      return items;
    }, tooltip);
    const dimension = editableSettings.find(key => key === check.dimension);
    if (dimension && isConsistencyVendor(group.vendor)) {
      item.policySetting = {vendor:group.vendor, group:group.group, dimension, revision};
      item.contextValue = 'consistencyEndpoint';
    }
    return item;
  }

  const roots = report.groups.length > 1 || report.groups.some(group => group.group !== 'selection')
    ? report.groups.map(group => branch(
      (isConsistencyVendor(group.vendor) ? consistencyVendors[group.vendor] : group.vendor) +
        (group.group === 'selection' ? '' : ' · ' + group.group),
      group.devices + (group.devices === 1 ? ' device' : ' devices'), () => group.checks.map(check => setting(check, group))))
    : report.groups.flatMap(group => group.checks.map(check => setting(check, group)));
  if (report.excluded.length) {
    roots.push(branch('Excluded captures', String(report.excluded.length), () =>
      report.excluded.map(({ deviceId, reason }) => ({ label: deviceId, description: reason, tooltip: reason }))));
  }
  return roots;
}
