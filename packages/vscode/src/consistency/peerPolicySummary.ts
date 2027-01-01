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
  representativeVendor: HierarchyMember['vendor'];
  /** Fleet drill-down only. Narrower overrides and blocked declarations do not contribute. */
  effectivePaths?: string[];
  unavailable: number;
  overridden: number;
  blocked: number;
}

interface PeerSetting extends Counts {
  dimension: ConsistencyDimension;
  unchecked: number;
  unavailable: number;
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

function summary(scope: 'fleet' | 'peer') {
  return { scope, settings: new Map<ConsistencyDimension, PeerSetting>(), rules: new Map<string, PeerRule>() };
}

type Summary = ReturnType<typeof summary>;

function countSetting(target: Summary, dimension: ConsistencyDimension, outcome: PolicyImpactRow | 'unchecked' | 'unavailable') {
  let setting = target.settings.get(dimension);
  if (!setting) {
    setting = { dimension, matched: 0, mismatched: 0, unassessed: 0, unchecked: 0, unavailable: 0, rules: [] };
    target.settings.set(dimension, setting);
  }
  if (typeof outcome === 'string') setting[outcome]++;
  else addCounts(setting, outcome);
}

/** Show superseded and blocked declarations, but attribute outcomes only to the winner. */
function countDeclaration(
  targets: Summary[], member: HierarchyMember, layer: HierarchyLayer, dimension: ConsistencyDimension,
  winner: HierarchyScope, row: PolicyImpactRow | 'unavailable',
) {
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
        representative: member.path, representativeVendor: member.vendor,
        ...(target.scope === 'fleet' && { effectivePaths: [] }),
        matched: 0, mismatched: 0, unassessed: 0, overridden: 0, blocked: 0, unavailable: 0,
      };
      target.rules.set(key, rule);
      target.settings.get(dimension)!.rules.push(rule);
    }
    if (row === 'unavailable') rule.unavailable++;
    else if (layer.blocked?.[dimension]) rule.blocked++;
    else if (layer.scope !== winner) rule.overridden++;
    else {
      // Prefer a path where this declaration actually wins for editing.
      if (!rule.matched && !rule.mismatched && !rule.unassessed) {
        rule.representative = member.path;
        rule.representativeVendor = member.vendor;
      }
      rule.effectivePaths?.push(member.path);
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
  const fleet = summary('fleet');
  const peers = comparison.groups.map(({ vendor, group }) => ({ vendor, group, paths: [] as string[], ...summary('peer') }));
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

  const remaining = new Map(policy.members.map(member => [member.path, member]));
  const layersFor = hierarchyLayerResolver(policy);
  function countMember(member: HierarchyMember, targets: Summary[], eligible: boolean) {
    const outcomes = byPath.get(member.path);
    const layers = layersFor(member);
    const winners = resolveHierarchySettings(layers);
    for (const dimension of consistencyDimensions(member.vendor)) {
      const winner = winners[dimension];
      if (!eligible && !winner) continue;
      const outcome = eligible ? outcomes?.[dimension] ?? 'unchecked' : 'unavailable';
      for (const target of targets) countSetting(target, dimension, outcome);
      if (!winner || outcome === 'unchecked') continue;
      for (const layer of layers) countDeclaration(targets, member, layer, dimension, winner.scope, outcome);
    }
  }

  for (const group of report.groups) {
    const member = remaining.get(group.group);
    if (!member || member.vendor !== group.vendor || group.devices !== 1) continue;
    remaining.delete(group.group);
    const id = deviceIds(group)[0];
    const peer = id === undefined ? undefined : peerById.get(id);
    const targets = [fleet];
    if (peer?.vendor === member.vendor) {
      peer.paths.push(member.path);
      targets.push(peer);
    }
    countMember(member, targets, true);
  }
  // The CLI excludes missing and ineligible members from setting results. Keep
  // their declarations visible in the fleet, without adding votes to any peer.
  for (const member of remaining.values()) countMember(member, [fleet], false);
  return {
    settings: [...fleet.settings.values()],
    peers: peers.map(({ vendor, group, paths, settings }) => ({ vendor, group, paths, settings: [...settings.values()] })),
  };
}
