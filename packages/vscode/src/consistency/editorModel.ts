import {
  compileHierarchy, hierarchyLayerResolver, hierarchySelector, consistencyLabels, validatePolicy, ConsistencyPolicyError, isConsistencyVendor,
  isEndpointDimension, isNoticeDimension, normaliseNotice, normalizePolicyRows, noticeKeysFor, noticeModes, parsePolicyDocument, serializePolicyDocument,
  sameConsistencyValues, validGroupLabel, validNoticeHostname, type ConsistencyGroup, type ConsistencyPolicy, type ConsistencyReport,
  type HierarchyRule, type PolicyDeviceImpact, type ConsistencyDevice,
} from '@sentriflow/core';
import {
  settingsFor, type EditorChange, type EditorCounts, type EditorImpact, type EditorInput, type EditorPolicy,
  type EditorRow, type EditorSetting, type EditorTarget,
} from './editorTypes';
import { editorScopes, hierarchyKey, hierarchyLabel, inheritedFor } from './editorHierarchy';
import { editTemplates, templateChanges } from './policyTemplates';
import { previewPolicy } from './policyPreview';
import { editorOverview, editorReport, groupExpected, selectedRequirement } from './editorMetrics';
export { editorReport } from './editorMetrics';

const maxInputLength = 256 * (512 + 2);
type Expected = ConsistencyPolicy['expected'];

function parseEditorInput({ vendor, dimension }: EditorTarget, input: EditorInput): string[] | undefined {
  if (!input || typeof input.text !== 'string') throw new ConsistencyPolicyError('Enter a requirement.');
  if (input.mode === 'clear') return undefined;
  if (input.mode === 'absent') return [];
  if (input.mode !== 'exact') throw new ConsistencyPolicyError('Choose a requirement.');
  if (input.noticeText) {
    if (!isNoticeDimension(dimension) || input.noticeText !== true) throw new ConsistencyPolicyError('Choose a banner setting.');
    const body = normaliseNotice(input.text);
    if (!body) throw new ConsistencyPolicyError('Enter a nonempty banner of up to 65,536 characters without control characters.');
    const mode = input.noticeMode ?? 'exact';
    if (!noticeModes.includes(mode)) throw new ConsistencyPolicyError('Choose a banner comparison mode.');
    const host = typeof input.hostname === 'string' ? input.hostname.trim() : '';
    if (mode.includes('hostname') && !validNoticeHostname(host)) {
      throw new ConsistencyPolicyError('Enter a valid sample hostname for this comparison mode.');
    }
    // Requirements are always fingerprints. Optional approved wording lives in separate policy metadata.
    return [noticeKeysFor(body, host)[mode]];
  }
  if (input.text.length > maxInputLength) throw new ConsistencyPolicyError('The value list is too long.');
  const values = normalizePolicyRows(vendor, dimension, input.text.split(/\r?\n/));
  if (!values.length) {
    const noun = isEndpointDimension(dimension) ? 'endpoint' : 'value';
    throw new ConsistencyPolicyError(`Enter at least one ${noun} or choose Require absence.`);
  }
  return values;
}

export function editPolicy(document: EditorPolicy, target: EditorTarget, input: EditorInput): EditorPolicy {
  if (!target || !isConsistencyVendor(target.vendor) || !settingsFor(target.vendor).includes(target.dimension) ||
      (target.scope !== 'platform' && target.scope !== 'group') || (document.version !== 3 && !validGroupLabel(target.group))) {
    throw new ConsistencyPolicyError('Choose a supported platform, peer group, and setting.');
  }
  const { vendor, group, dimension, scope } = target;
  if (document.version === 1 && (vendor !== document.vendor || scope !== 'platform')) {
    throw new ConsistencyPolicyError('A version 1 policy can only edit its platform defaults.');
  }

  if (input.enforced !== undefined && (typeof input.enforced !== 'boolean' ||
      (input.enforced && (document.version !== 3 || target.hierarchyScope === 'device' || input.mode === 'clear')))) {
    throw new ConsistencyPolicyError('Enforcement requires a setting at Global, Vendor, Site or Role scope.');
  }
  const values = parseEditorInput(target, input);
  function finish(draft: EditorPolicy): EditorPolicy {
    const next = editTemplates(document, draft, target, input, values);
    if (next.version === 1 && !Object.keys(next.expected).length) return next;
    if (next.version === 3) {
      // Compilation checked the rules. Revalidate template count and combined size on additions.
      if (input.templateName || input.storeText) return parsePolicyDocument(serializePolicyDocument(next));
      return next;
    }
    return parsePolicyDocument(JSON.stringify(next));
  }
  function update(expected: Expected): void {
    if (values === undefined) delete expected[dimension];
    else expected[dimension] = values;
  }

  if (document.version === 3) {
    const member = document.members.find(member => member.vendor === vendor && member.path === group);
    if (!member || !target.hierarchyScope || !editorScopes.includes(target.hierarchyScope)) {
      throw new ConsistencyPolicyError('Choose a hierarchy member and edit scope.');
    }
    const selector = hierarchySelector(member, target.hierarchyScope);
    const key = hierarchyKey(selector);
    const rules = [...document.rules];
    const index = rules.findIndex(rule => hierarchyKey(rule) === key);
    const expected = {...rules[index]?.expected};
    update(expected);
    const enforced = new Set(rules[index]?.enforced);
    if (values === undefined || input.enforced === false) enforced.delete(dimension);
    else if (input.enforced) enforced.add(dimension);
    const rule = {...selector, expected, ...(enforced.size && { enforced: [...enforced] })};
    if (index >= 0) {
      if (Object.keys(expected).length) rules[index] = rule;
      else rules.splice(index, 1);
    } else if (Object.keys(expected).length) rules.push(rule);
    return finish(compileHierarchy({version: 3, members: document.members, rules,
      ...(document.precedence && {precedence: document.precedence})}));
  }

  const draft = structuredClone(document);
  if (draft.version === 1) {
    update(draft.expected);
  } else {
    const platform = draft.platforms[vendor] ?? { expected: {}, groups: {} };
    if (scope === 'platform') update(platform.expected);
    else {
      const overrides = Object.hasOwn(platform.groups, group) ? platform.groups[group]! : {};
      update(overrides);
      if (Object.keys(overrides).length) platform.groups[group] = overrides;
      else delete platform.groups[group];
    }
    if (Object.keys(platform.expected).length || Object.keys(platform.groups).length) draft.platforms[vendor] = platform;
    else delete draft.platforms[vendor];
  }
  return finish(draft);
}

function evaluate(report: ConsistencyReport, document: EditorPolicy) {
  const devices = new Map<string, PolicyDeviceImpact>();
  const policy = document.version === 1 && !Object.keys(document.expected).length
    ? { version: 2 as const, grouping: { by: 'platform' as const }, platforms: {} } : document;
  const { result, preview: { impact } } = previewPolicy(report, policy, 'selected', device => devices.set(device.deviceId, device));
  const { matched, mismatched, unassessed, untargeted, exitCode, gaps } = impact;
  const counts: EditorCounts = { matched, mismatched, unassessed, untargeted, exitCode, gaps: gaps.length };
  // Whole-policy status is determined by one requirement. Never pair that
  // requirement's explanation with a different setting selected in the form.
  const actual = new Map<string, string[]>();
  const additional = new Map<string, string[]>();
  for (const finding of [...result.unassessed, ...result.mismatches]) {
    const { deviceId, dimension } = finding;
    if (!deviceId || !dimension) continue;
    const primary = devices.get(deviceId);
    if (!primary) continue;
    if (primary.dimension === dimension) {
      if (primary.bucket === 'mismatched' && 'actual' in finding) actual.set(deviceId, finding.actual);
      continue;
    }
    const others = additional.get(deviceId) ?? [];
    others.push(consistencyLabels[dimension] + ('actual' in finding ? ' (mismatch)' : ' (unassessed)'));
    additional.set(deviceId, others);
  }
  return { devices, counts, rows: impact.rows, actual, additional };
}

function evaluateDraft(
  report: ConsistencyReport, document: EditorPolicy, dimension: EditorSetting, devices?: readonly ConsistencyDevice[],
) {
  const current = editorReport(report, document, devices);
  const selected = selectedRequirement(current, document, dimension);
  return { report: current, policy: evaluate(current, document), setting: evaluate(selected.report, selected.document) };
}

type Observation = Pick<EditorRow, 'lines' | 'reason' | 'observed' | 'vtyIssues'>;

function observedByDevice(group: ConsistencyGroup, dimension: EditorSetting): Map<string, Observation> {
  const observations = new Map<string, Observation>();
  const check = group.checks.find(entry => entry.dimension === dimension);
  for (const { values, devices } of check?.variants ?? []) {
    for (const { deviceId, lines } of devices) observations.set(deviceId, { observed: values, lines });
  }
  for (const { deviceId, lines, reason } of check?.unassessed ?? []) observations.set(deviceId, { lines, reason });
  for (const deviceId of check?.unknown ?? []) {
    if (!observations.has(deviceId)) observations.set(deviceId, { lines: [] });
  }

  // A legacy report can have devices in a group without a check for the selected setting.
  const addDevice = (deviceId: string) => {
    if (!observations.has(deviceId)) observations.set(deviceId, { lines: [] });
  };
  if (observations.size < group.devices) {
    for (const entry of group.checks) {
      entry.unknown.forEach(addDevice);
      for (const variant of entry.variants) for (const { deviceId } of variant.devices) addDevice(deviceId);
    }
  }
  for (const { deviceId, ...issue } of check?.vtyIssues ?? []) {
    const observation = observations.get(deviceId);
    if (observation) (observation.vtyIssues ??= []).push({ ...issue, lines: [...issue.lines] });
  }
  return observations;
}

export function editorImpact(
  report: ConsistencyReport, before: EditorPolicy, after: EditorPolicy, dimension: EditorSetting,
  target?: EditorTarget, devices?: readonly ConsistencyDevice[], previousReport?: ConsistencyReport,
): EditorImpact {
  const start = evaluateDraft(previousReport ?? report, before, dimension, devices);
  const end = before === after ? start : evaluateDraft(report, after, dimension, devices);
  const overview = editorOverview(end.report, after, end.policy.rows, target);
  const rows: EditorRow[] = [];
  // When a peer grouping cannot be converted, compare by capture identity.
  // A v2 directory name and a v3 inventory path are not interchangeable.
  const priorByDevice = new Map<string, {observation: Observation; expected: Expected}>();
  for (const group of start.report.groups) {
    const expected = groupExpected(before, group);
    for (const [id, observation] of observedByDevice(group, dimension)) priorByDevice.set(id, {observation, expected});
  }
  function evidence(draft: typeof start, id: string, requirements?: Expected, observation?: Observation) {
    const device = draft.policy.devices.get(id);
    const setting = draft.setting.devices.get(id);
    const other = device && device.bucket !== 'matched' && device.dimension !== dimension ? device : undefined;
    const settingLines = observation?.lines.length ? observation.lines : setting?.lines ?? [];
    const settingReason = setting?.reason ?? observation?.reason;
    return {
      settingLines, settingReason, observed: observation?.observed, expected: requirements?.[dimension],
      lines: other?.lines ?? settingLines, reason: other ? other.reason : settingReason,
      issueSetting: other && consistencyLabels[other.dimension],
      issueObserved: other && draft.policy.actual.get(id), issueExpected: other && requirements?.[other.dimension],
      otherIssues: draft.policy.additional.get(id),
    };
  }
  for (const group of end.report.groups) {
    const expected = groupExpected(after, group);
    const observations = observedByDevice(group, dimension);
    for (const deviceId of [...observations.keys()].sort()) {
      const observation = observations.get(deviceId)!;
      const prior = priorByDevice.get(deviceId);
      const previous = prior?.expected[dimension];
      const next = expected[dimension];
      // Unchecked (undefined) and required absence ([]) are distinct requirements.
      const changed = previous !== next && (!previous || !next || !sameConsistencyValues(previous, next));
      rows.push({
        deviceId, vendor: group.vendor, group: group.group,
        ...(changed && {requirementChanged:true}),
        before: start.policy.devices.get(deviceId)?.bucket ?? 'unchecked',
        after: end.policy.devices.get(deviceId)?.bucket ?? 'unchecked',
        settingBefore: start.setting.devices.get(deviceId)?.bucket ?? 'unchecked',
        settingAfter: end.setting.devices.get(deviceId)?.bucket ?? 'unchecked',
        prior: evidence(start, deviceId, prior?.expected, prior?.observation),
        ...evidence(end, deviceId, expected, observation), vtyIssues: observation.vtyIssues,
      });
    }
  }
  return {
    before: start.policy.counts, after: end.policy.counts, diagnostics: validatePolicy(after, end.report),
    settingBefore: start.setting.counts, settingAfter: end.setting.counts, overview, rows,
  };
}

type Declaration = Omit<EditorChange, 'before' | 'after'> & { values: string[]; enforced?: boolean; selector?: Omit<HierarchyRule, 'expected'> };

function declarations(document: EditorPolicy): Map<string, Declaration> {
  const settings = new Map<string, Declaration>();
  function add(vendor: string, expected: Expected, group?: string): void {
    for (const [dimension, values] of Object.entries(expected)) {
      if (values) settings.set(JSON.stringify([vendor, group, dimension]), { vendor, group, dimension, values });
    }
  }
  if (document.version === 1) add(document.vendor, document.expected);
  else if (document.version === 3) {
    for (const {expected, enforced, ...selector} of document.rules) {
      for (const [dimension, values] of Object.entries(expected)) {
        settings.set(JSON.stringify([hierarchyKey(selector), dimension]), {
          vendor: selector.vendor ?? '', dimension, values, selector, hierarchyLabel: hierarchyLabel(selector),
          enforced: !!enforced?.includes(dimension as EditorSetting),
        });
      }
    }
  } else for (const [vendor, platform] of Object.entries(document.platforms)) {
    add(vendor, platform.expected);
    for (const [group, expected] of Object.entries(platform.groups)) add(vendor, expected, group);
  }
  return settings;
}

export function policyChanges(before: EditorPolicy, after: EditorPolicy): EditorChange[] {
  if (before === after) return [];
  const start = declarations(before);
  const end = declarations(after);
  const changes = templateChanges(before, after);
  const previousOrder = before.version === 3 ? before.precedence ?? 'role-wins' : 'role-wins';
  if (after.version === 3 && previousOrder !== (after.precedence ?? 'role-wins')) {
    changes.push({vendor:'', dimension:'precedence', precedence:{
      before:previousOrder, after:after.precedence ?? 'role-wins',
    }});
  }
  for (const key of new Set([...start.keys(), ...end.keys()])) {
    const original = start.get(key);
    const edited = end.get(key);
    if (original && edited && original.enforced === edited.enforced && sameConsistencyValues(original.values, edited.values)) continue;
    const { vendor, group, dimension, selector, hierarchyLabel } = (original ?? edited)!;
    const change: EditorChange = { vendor, group, dimension, before: original && [...original.values], after: edited && [...edited.values] };
    if (selector && (!original || !edited)) {
      const defaults = original ? after : before;
      if (defaults.version === 3) Object.assign(change, inheritedFor(defaults, selector, dimension as EditorSetting));
    } else if (group !== undefined && (!original || !edited)) {
      const defaults = original ? end : start;
      const inherited = defaults.get(JSON.stringify([vendor, undefined, dimension]));
      if (inherited) change.inherited = [...inherited.values];
    }
    if (hierarchyLabel) {
      change.hierarchyLabel = hierarchyLabel;
      change.selector = selector;
    }
    if (original?.enforced) change.beforeEnforced = true;
    if (edited?.enforced) change.afterEnforced = true;
    changes.push(change);
  }
  return changes;
}

/** Include every staged path, independent of the target currently being inspected.
 * Count removed declarations against the original, and the rest against the draft. */
export function reviewChanges(before: EditorPolicy, after: EditorPolicy): EditorChange[] {
  const changes = policyChanges(before, after);
  for (const side of ['before','after'] as const) {
    const policy = side === 'before' ? before : after;
    if (policy.version !== 3) continue;
    const paths = new Map<string, EditorChange[]>();
    for (const change of changes) {
      if (!change.selector || (change.after === undefined) !== (side === 'before')) continue;
      const key = hierarchyKey(change.selector);
      const items = paths.get(key) ?? [];
      items.push(change);
      paths.set(key, items);
      change.coverage = {effective: 0, overridden: 0};
    }
    if (!paths.size) continue;
    const resolve = hierarchyLayerResolver(policy);
    for (const member of policy.members) {
      const layers = resolve(member);
      for (const {scope} of layers) {
        const items = paths.get(hierarchyKey(hierarchySelector(member, scope)));
        if (!items) continue;
        for (const {dimension, coverage} of items) {
          const setting = dimension as EditorSetting;
          if (!coverage || !settingsFor(member.vendor).includes(setting)) continue;
          const winner = layers.findLast(layer => layer.expected[setting] !== undefined);
          if (winner?.scope === scope) coverage.effective++;
          else coverage.overridden++;
        }
      }
    }
  }
  return changes;
}
