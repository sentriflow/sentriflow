import {
  agreementLevel, buildPolicyImpact, hierarchyLayerResolver, consistencyDimensions, ConsistencyPolicyError, effectivePeerExpected,
  evaluateConsistencyPolicy, evaluatePeerPolicy, implicitAccessSetting, isConsistencyVendor, parsePolicyDocument,
  type ConsistencyDimension, type ConsistencyPolicy, type ConsistencyReport, type ConsistencyVendor, type PeerPolicy,
  type PolicyDeviceImpact, type HierarchyScope,
} from '@sentriflow/core';

type Declaration = {
  vendor: ConsistencyVendor;
  group?: string;
  dimension: ConsistencyDimension;
  values: string[];
  source: 'platform' | 'group' | 'majority' | HierarchyScope;
  agreement?: ReturnType<typeof agreementLevel>;
  enforced?: boolean;
  count?: number;
  compared?: number;
  devices?: number;
};

export type ExportDraft = ReturnType<typeof previewPolicy> & { requestId: number };

/** Evaluate the very document that can be saved. Inferred settings never mutate the review. */
export function previewPolicy(
  report: ConsistencyReport, original: ConsistencyPolicy | PeerPolicy, mode: 'selected' | 'merged',
  visitDevice?: (device: PolicyDeviceImpact) => void,
) {
  if (original.version === 3 && mode === 'merged') {
    throw new ConsistencyPolicyError('Save the authored hierarchy. A single device cannot establish a peer majority.');
  }
  const draft = mode === 'merged' ? structuredClone(original) : original;
  const rows: Declaration[] = [];
  const omitted: ConsistencyDimension[] = [];
  const declarations = (vendor: ConsistencyVendor, expected: ConsistencyPolicy['expected'], group?: string) => {
    for (const dimension of consistencyDimensions(vendor)) {
      const values = expected[dimension];
      if (values) rows.push({ vendor, group, dimension, values, source: group === undefined ? 'platform' : 'group' });
    }
  };
  if (draft.version === 1) declarations(draft.vendor, draft.expected);
  else if (draft.version === 3) {
    // The editor requests counts only. Build provenance rows on explicit report export.
    if (!visitDevice) {
      const resolve = hierarchyLayerResolver(draft);
      for (const member of draft.members) {
        const {vendor, path: group} = member;
        const layers = resolve(member);
        for (const dimension of consistencyDimensions(vendor)) {
          const source = layers.findLast(layer => layer.expected[dimension] !== undefined);
          if (source) rows.push({vendor, group, dimension, values: source.expected[dimension]!, source: source.scope,
            ...(source.enforced?.includes(dimension) && {enforced:true})});
        }
      }
    }
  } else for (const [vendor, platform] of Object.entries(draft.platforms)) {
    if (!isConsistencyVendor(vendor)) continue;
    declarations(vendor, platform.expected);
    for (const [group, settings] of Object.entries(platform.groups)) declarations(vendor, settings, group);
  }

  if (mode === 'merged') {
    for (const { vendor, group, devices, checks } of report.groups) {
      if (!isConsistencyVendor(vendor) || (draft.version === 1 && vendor !== draft.vendor)) continue;
      const required = draft.version === 1 ? draft.expected : effectivePeerExpected(draft, vendor, group);
      for (const check of checks) {
        const { dimension, compared, majority } = check;
        if (required[dimension]) continue;
        if (!majority || implicitAccessSetting(check)) {
          if (draft.version === 1) omitted.push(dimension);
          continue;
        }
        const { values, count } = majority;
        if (draft.version === 1) draft.expected[dimension] = values;
        else {
          const platform = draft.platforms[vendor] ??= { expected: {}, groups: {} };
          const existing = Object.hasOwn(platform.groups, group) ? platform.groups[group] : undefined;
          platform.groups[group] = { ...existing, [dimension]: values };
        }
        rows.push({ vendor, group: draft.version === 2 ? group : undefined, dimension, values, source: 'majority',
          agreement: agreementLevel(count, compared), count, compared, devices });
      }
    }
  }

  if (draft.version === 1 && !rows.length) {
    throw new ConsistencyPolicyError('Choose at least one expected setting before exporting.');
  }
  // A compiled hierarchy has already been parsed. Round-tripping its derived
  // evaluation groups as declarations would turn inheritance into fixed overrides.
  const document = draft.version === 3 ? draft : parsePolicyDocument(JSON.stringify(draft));
  const result = document.version === 1 ? evaluateConsistencyPolicy(report, document) : evaluatePeerPolicy(report, document);
  const impact = buildPolicyImpact(report, result, visitDevice);
  const grouping = document.version !== 1 ? document.grouping : undefined;
  const sources = new Map(rows.map(row => [JSON.stringify([row.vendor, row.group, row.dimension]), row.source]));
  const effective = impact.rows.map(row => ({
    ...row,
    source: sources.get(JSON.stringify([row.vendor, row.group, row.dimension])) ??
      sources.get(JSON.stringify([row.vendor, undefined, row.dimension])),
  }));
  const preview = {
    mode, rows, omitted, weakCount: rows.filter(row => row.agreement === 'Weak').length,
    by: grouping?.by, groupCount: report.groups.length,
    memberCount: grouping?.members?.length ?? 0, patternCount: grouping?.patterns?.length ?? 0,
    impact: { ...impact, rows: effective },
  };
  return { document, result, preview };
}
