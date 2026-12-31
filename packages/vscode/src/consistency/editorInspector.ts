import {
  consistencyDimensions, hierarchyLayers, resolveHierarchySettings,
  type ConsistencyDimension, type HierarchyPolicy, type HierarchyScope,
} from '@sentriflow/core';
import type { EditorTarget } from './editorTypes';

interface InspectorSetting {
  scope: HierarchyScope;
  enforced: boolean;
  other: {
    scope: HierarchyScope;
    values: string[];
    blocked: boolean;
    enforced: boolean;
  }[];
}

/** Supplement the existing overview for one member only. The overview already
 * carries effective values and capture results, including banner fingerprints. */
export function deviceInspector(document: HierarchyPolicy, target: EditorTarget) {
  const member = document.members.find(({vendor, path}) => vendor === target.vendor && path === target.group);
  if (!member) return;
  const layers = hierarchyLayers(document, member);
  const effective = resolveHierarchySettings(layers);
  const settings: Partial<Record<ConsistencyDimension, InspectorSetting>> = {};
  for (const dimension of consistencyDimensions(member.vendor)) {
    const winner = effective[dimension];
    if (!winner) continue;
    const other = layers.flatMap(layer => {
      if (layer.scope === winner.scope) return [];
      const blocked = layer.blocked?.[dimension];
      const values = blocked ?? layer.expected[dimension];
      return values === undefined ? [] : [{
        scope: layer.scope, values, blocked: blocked !== undefined,
        enforced: layer.enforced?.includes(dimension) ?? false,
      }];
    });
    settings[dimension] = { scope: winner.scope, enforced: winner.enforced, other };
  }
  return { path: member.path, order: layers.map(layer => layer.scope), settings };
}

export const inspectorHtml = `
  <div id="inspector-info" class="small" hidden>
    <p id="inspector-order"></p>
    <p id="inspector-help" class="muted"></p>
  </div>`;

export const inspectorStyles = `
  #inspector-info { padding: 6px 10px; border-top: 1px solid var(--border); background: var(--surface); }
  #inspector-help { margin-top: 3px; }
  .inspector-source { font-weight: 600; }
  .inspector-trace { margin-top: 2px; }
  .inspector-trace summary { padding: 3px 0; }
  .inspector-trace li { padding: 3px 0 3px 8px; border-inline-start: 2px solid var(--border); }
  .inspector-trace li + li { margin-top: 3px; }
  .inspector-trace p { margin-bottom: 1px; }
`;

export const inspectorScript = String.raw`
  function renderInspector() {
    const model = state.hierarchy && showingDevice() && (preview?.inspector || state.inspector);
    const visible = model && model.path === state.target.group;
    byId('inspector-info').hidden = !visible;
    if (!visible) return;
    setText('inspector-order', 'Evaluation order · ' + model.order.map(scope => scopeNames[scope]).join(' → '));
    const help = 'The last requirement wins unless an earlier one is enforced. ';
    const picker = editScope() === 'device' ? 'Target device' : 'Preview on device';
    setText('inspector-help', help + 'Use ' + picker + ' to inspect another device.');
    return model.settings;
  }

  function inspectorTrace(row, setting, expanded) {
    const trace = node('details', undefined, 'inspector-trace');
    trace.dataset.dimension = row.dimension;
    trace.open = expanded;
    const blockedCount = setting.other.filter(rule => rule.blocked).length;
    const overriddenCount = setting.other.length - blockedCount;
    const label = [overriddenCount && number(overriddenCount) + ' overridden',
      blockedCount && number(blockedCount) + ' blocked'].filter(Boolean).join(' · ');
    const summary = node('summary', label);
    summary.setAttribute('aria-label', label + ' · Other requirements for ' + settingName(row.dimension));
    const rules = node('ul');
    for (const rule of setting.other) {
      const item = node('li');
      const reason = rule.blocked ? 'Blocked by ' + scopeNames[setting.scope] : 'Overridden';
      const lock = rule.enforced ? ' · Enforcement inactive' : '';
      item.append(node('p', scopeNames[rule.scope] + ' · ' + reason + lock, 'muted'),
        valueNode(rule.values, 'Unchecked', 'Require absence'));
      addNoticeView(item, rule.values[0], row.dimension);
      rules.append(item);
    }
    trace.append(summary, rules);
    return trace;
  }
`;
