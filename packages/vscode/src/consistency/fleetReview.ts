import {
  buildPolicyImpact, consistencyDimensions, effectivePeerExpected, evaluatePeerPolicy, groupPeers,
  hierarchyLayerResolver, isConsistencyVendor, sameConsistencyValues, type ConsistencyDevice, type ConsistencyReport, type PeerPolicy,
} from '@sentriflow/core';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { peerPolicySummary } from './peerPolicySummary';

/** Derive the report from the exact policy projection used by CLI and export.
 * Never pass raw profiles or notice templates to a webview.
 */
export function fleetReview(scan: ConsistencySnapshot, document: PeerPolicy, comparison: ConsistencyReport) {
  const fleet = buildPolicyImpact(scan.report, evaluatePeerPolicy(scan.report, document));
  const peerPolicy = document.version === 3 ? peerPolicySummary(document, scan.report, comparison, fleet) : undefined;
  const hostnames = Object.fromEntries((scan.devices ?? []).flatMap(({deviceId, profile}) => {
    const name = scan.sources.get(deviceId)?.hostname ?? profile?.hostname;
    return name ? [[deviceId, name]] : [];
  }));
  return {fleet, comparison, hostnames, memberCount: document.version === 3 ? document.members.length : undefined, peerPolicy};
}

/** Changing the winning rule can matter even when a different setting still fails. */
export function changedGroups(before: PeerPolicy, after: PeerPolicy, devices: readonly ConsistencyDevice[] = []): string[] {
  if (after.version !== 3) return [];
  const original = before.version === 3 ? hierarchyLayerResolver(before) : undefined;
  // Unmappable group choices cannot be migrated. Starting blank drops every
  // previous declaration, including defaults on otherwise eligible members.
  const removed = new Set<string>();
  if (before.version === 2) {
    for (const device of groupPeers(devices, before.grouping)) {
      if (!device.excluded && device.path && device.group && isConsistencyVendor(device.vendor) &&
          Object.keys(effectivePeerExpected(before, device.vendor, device.group)).length) removed.add(device.path);
    }
  }
  const revised = hierarchyLayerResolver(after);
  return after.members.filter(member => {
    if (removed.has(member.path)) return true;
    const previous = original?.(member);
    const next = revised(member);
    return consistencyDimensions(member.vendor).some(key => {
      const a = previous?.findLast(layer => layer.expected[key] !== undefined);
      const b = next.findLast(layer => layer.expected[key] !== undefined);
      return a?.scope !== b?.scope || !!a?.enforced?.includes(key) !== !!b?.enforced?.includes(key) ||
        !sameConsistencyValues(a?.expected[key] ?? [], b?.expected[key] ?? []);
    });
  }).map(({path}) => path);
}
