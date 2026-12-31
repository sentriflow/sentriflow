export const inheritanceScript = String.raw`
  function describeValue(values) {
    return values?.length ? values.map(value => displayValue(value)).join(', ') : values ? 'absence' : 'no requirement';
  }

  function renderHierarchy() {
    const hierarchy = preview?.hierarchy || state.hierarchy;
    const selected = editScope();
    const layerIndex = hierarchy.layers.findIndex(layer => layer.scope === selected);
    const trail = hierarchy.layers.slice(0, layerIndex + 1);
    const eligible = layer => !layer.blocked && layer.values !== undefined;
    const effective = trail.findLast(eligible);
    const inherited = trail.slice(0, -1).findLast(eligible);
    const varied = hierarchy.varied && !showingDevice();
    const mixed = varied && (hierarchy.declared === undefined || hierarchy.blocked);
    const reversed = hierarchy.precedence === 'site-wins';
    const device = currentGroup();
    const isDevice = selected === 'device';
    const text = showingDevice() ? ' · Previewing ' + deviceName(device) : '';
    const help = isDevice ? 'Editing only ' + deviceName(device) + '.' :
      countOf(hierarchy.affected, 'inventory device') + ' affected at this level' +
      (hierarchy.overridden ? ' · ' + countOf(hierarchy.overridden, 'device') +
        (reversed ? ' with higher priority rules' : ' with narrower overrides') : '') + text;
    setText('hierarchy-help', help);
    const warning = [];
    const scope = scopeNames[selected];
    const total = hierarchy.affected + hierarchy.overridden + (hierarchy.blocked || 0);
    if (hierarchy.declared !== undefined && hierarchy.affected < total) {
      warning.push(hierarchy.affected ? 'This setting applies to ' + number(hierarchy.affected) + ' of ' + countOf(total, 'device') + '.' :
        'No device uses this ' + scope + ' setting.');
      if (hierarchy.overridden) warning.push('Later rules take precedence for ' + countOf(hierarchy.overridden, 'device') + '.');
    }
    if (hierarchy.blocked) {
      const origin = scopeNames[hierarchy.blockedBy] || 'An earlier level';
      warning.push(origin + ' enforces this setting for ' + countOf(hierarchy.blocked, 'device') +
        '. A local requirement stays saved but cannot override it.');
    }
    if (warning.length) {
      setText('override-note', warning.join(' '));
      byId('inherit-below').hidden = !hierarchy.overridden || hierarchy.canInheritBelow === false || hierarchy.declared === undefined;
      setText('inherit-below', 'Use ' + scope + ' setting instead…');
      byId('override-help').hidden = false;
    }
    setText('effective-label', dirty() && !preview?.hierarchy ? 'Staged value' : 'Effective at ' + scopeNames[selected]);
    byId('effective').replaceChildren(mixed ? 'Varies by role' : valueNode(effective?.values, 'Unchecked', 'Require absence'));
    if (!mixed && input.text !== effective?.values?.[0]) addNoticeView(byId('effective'), effective?.values?.[0], state.target.dimension);
    setText('source', mixed ? 'Select a preview device' : effective ? effective.label + (effective.enforced ? ' · Enforced' : '') : 'No requirement');
    if (showingDevice()) {
      const winner = hierarchy.layers.find(layer => layer.scope === hierarchy.source);
      const row = (preview?.impact || state.impact).rows.find(row => row.vendor === device.vendor && row.group === device.group);
      const evidence = byId('preview-result');
      if (!row) evidence.replaceChildren(node('span', 'No eligible capture', 'muted'));
      else {
        const [label, style] = statuses[row.settingAfter];
        evidence.replaceChildren('Observed ', valueNode(row.observed, 'Could not determine', 'No explicit setting'), ' · ',
          ...(isDevice ? [] : [winner ? scopeNames[winner.scope] + ' expects ' : '',
            valueNode(winner?.values, 'No requirement', 'Require absence'), ' · ']), node('strong', label, style));
      }
    }
    const layers = showingDevice() ? hierarchy.layers : trail;
    const winner = layers.findLast(eligible);
    byId('hierarchy-layers').replaceChildren(...layers.map(layer => {
      const item = node('li', undefined, layer.scope === selected ? 'active-layer' : '');
      if (!showingDevice() && selected === 'site' && layer.scope === 'role') {
        item.append(node('strong', 'Role'), node('div', varied ? 'Varies by role. Select a preview device to see its source.' : 'Select a preview device to see its role.', 'muted'));
        return item;
      }
      const status = mixed && layer.scope === 'site' ? 'Depends on role' : layer.blocked ? 'Blocked by enforcement' :
        layer === winner ? 'Effective source' : layer.values !== undefined ? 'Overridden' : 'No local requirement';
      item.append(node('strong', layer.label),
        node('div', status + (layer.enforced ? layer.blocked ? ' · Enforcement inactive' : ' · Enforced' : ''), 'muted'),
        ...(layer.values === undefined ? [] : [valueNode(layer.values, 'Unchecked', 'Require absence')]));
      addNoticeView(item, layer.values?.[0], state.target.dimension);
      return item;
    }));
    const existing = state.hierarchy.declared !== undefined;
    const parent = !varied && inherited && scopeNames[inherited.scope];
    const clear = existing ? parent ? 'Remove override · inherit from ' + parent : 'Remove requirement' :
      parent ? 'Inherit from ' + parent : 'No requirement';
    setText('unset', clear);
    setText('remove-requirement', parent ? 'Remove override' : 'Remove requirement');
    const fallback = varied ? 'Inherited values vary by role. Select a preview device.' : inherited ? 'Inherit ' + describeValue(inherited.values) + ' from ' + inherited.label + '.' :
      (isDevice ? deviceName(device) + ' will be unchecked for this setting.' : 'Devices without another rule will be unchecked for this setting.');
    const hint = input.mode === 'absent' ? 'Require absence checks that the setting is missing.' : '';
    const consequence = input.mode === 'clear' ? fallback : 'Without this rule · ' + fallback;
    setText('mode-help', [hint, consequence].filter(Boolean).join(' '));
  }
`;
