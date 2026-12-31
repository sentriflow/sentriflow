import {
  consistencyDimensions, hierarchyLayerResolver, hierarchySelector, resolveHierarchySettings,
  type ConsistencyDimension, type ConsistencyGroup, type ConsistencyReport, type HierarchyMember,
  type HierarchyLayer, type HierarchyPolicy, type HierarchyScope, type PolicyImpact, type PolicyImpactRow,
} from '@sentriflow/core';

type Counts = Pick<PolicyImpactRow, 'matched' | 'mismatched' | 'unassessed'>;

interface PeerRule extends Counts, Partial<HierarchyMember> {
  scope: HierarchyScope;
  expected: string[];
  enforced: boolean;
  representative: string;
  overridden: number;
  blocked: number;
}

interface PeerSetting extends Counts {
  dimension: ConsistencyDimension;
  unchecked: number;
  rules: PeerRule[];
}

function addCounts(totals: Counts, row: Counts) {
  totals.matched += row.matched;
  totals.mismatched += row.mismatched;
  totals.unassessed += row.unassessed;
}

/** A check partitions every eligible capture into one variant or unknown. */
function deviceIds(group: ConsistencyGroup): string[] {
  const check = group.checks[0];
  return check ? [...check.unknown, ...check.variants.flatMap(v => v.devices.map(d => d.deviceId))] : [];
}

function summary() {
  return { settings: new Map<ConsistencyDimension, PeerSetting>(), rules: new Map<string, PeerRule>() };
}

type Summary = ReturnType<typeof summary>;

function countSetting(target: Summary, dimension: ConsistencyDimension, row?: PolicyImpactRow) {
  let setting = target.settings.get(dimension);
  if (!setting) {
    setting = { dimension, matched: 0, mismatched: 0, unassessed: 0, unchecked: 0, rules: [] };
    target.settings.set(dimension, setting);
  }
  if (row) addCounts(setting, row);
  else setting.unchecked++;
}

/** Show superseded and blocked declarations, but attribute outcomes only to the winner. */
function countDeclaration(
  targets: Summary[], member: HierarchyMember, layer: HierarchyLayer, row: PolicyImpactRow, effective: boolean,
) {
  const { dimension } = row;
  const expected = layer.expected[dimension] ?? layer.blocked?.[dimension];
  if (!expected) return;
  // A compiled hierarchy has exactly one declaration per selector and setting.
  const selector = hierarchySelector(member, layer.scope);
  const key = JSON.stringify([dimension, selector]);
  for (const target of targets) {
    let rule = target.rules.get(key);
    if (!rule) {
      rule = {
        ...selector, scope: layer.scope, expected, enforced: layer.enforced?.includes(dimension) ?? false,
        representative: member.path, matched: 0, mismatched: 0, unassessed: 0, overridden: 0, blocked: 0,
      };
      target.rules.set(key, rule);
      target.settings.get(dimension)!.rules.push(rule);
    }
    if (layer.blocked?.[dimension]) rule.blocked++;
    else if (!effective) rule.overridden++;
    else {
      // Prefer a path where this declaration actually wins for editing.
      if (!rule.matched && !rule.mismatched && !rule.unassessed) rule.representative = member.path;
      addCounts(rule, row);
    }
  }
}

/** Join observations to the CLI's per-path outcomes by capture ID. The peer
 * grouping can cut across policy selectors, and can have different exclusions.
 * Never re-evaluate observations here (notably, notice modes may differ). */
export function peerPolicySummary(
  policy: HierarchyPolicy, report: ConsistencyReport, comparison: ConsistencyReport, impact: PolicyImpact,
) {
  const fleet = summary();
  const peers = comparison.groups.map(({ vendor, group }) => ({ vendor, group, paths: [] as string[], ...summary() }));
  const peerById = new Map<string, typeof peers[number]>();
  comparison.groups.forEach((group, index) => {
    for (const id of deviceIds(group)) peerById.set(id, peers[index]!);
  });
  const byPath = new Map<string, Partial<Record<ConsistencyDimension, PolicyImpactRow>>>();
  for (const row of impact.rows) {
    const settings = byPath.get(row.group) ?? {};
    settings[row.dimension] = row;
    byPath.set(row.group, settings);
  }

  const members = new Map(policy.members.map(member => [member.path, member]));
  const layersFor = hierarchyLayerResolver(policy);
  for (const group of report.groups) {
    const member = members.get(group.group);
    if (!member || member.vendor !== group.vendor || group.devices !== 1) continue;
    const id = deviceIds(group)[0];
    const peer = id === undefined ? undefined : peerById.get(id);
    const targets = [fleet];
    if (peer?.vendor === member.vendor) {
      peer.paths.push(member.path);
      targets.push(peer);
    }
    const outcomes = byPath.get(member.path);
    const layers = layersFor(member);
    const winners = resolveHierarchySettings(layers);
    for (const dimension of consistencyDimensions(member.vendor)) {
      const row = outcomes?.[dimension];
      for (const target of targets) countSetting(target, dimension, row);
      if (row) for (const layer of layers) countDeclaration(targets, member, layer, row, winners[dimension]?.scope === layer.scope);
    }
  }
  return {
    settings: [...fleet.settings.values()],
    peers: peers.map(({ vendor, group, paths, settings }) => ({ vendor, group, paths, settings: [...settings.values()] })),
  };
}
