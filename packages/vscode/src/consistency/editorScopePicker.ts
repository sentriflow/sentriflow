import { editorScopeNames, editorScopes } from './editorHierarchy';

export const scopePickerHtml = `
  <div id="hierarchy-field" class="field" hidden>
    <h3 id="hierarchy-title">Edit scope</h3>
    <div id="hierarchy-picker" class="scope-picker" role="group" aria-labelledby="hierarchy-title" aria-describedby="hierarchy-help">
      ${editorScopes.map(scope => `<button id="hierarchy-${scope}" type="button" aria-pressed="false">${editorScopeNames[scope]}</button>`).join('')}
    </div>
    <div id="hierarchy-path" class="field" hidden>
      <label for="hierarchy-path-picker" id="hierarchy-path-label">Target</label>
      <select id="hierarchy-path-picker"></select>
    </div>
    <div id="hierarchy-chooser" class="field" hidden>
      <div class="bar">
        <label for="hierarchy-device-picker" id="hierarchy-device-label">Target device</label>
        <button type="button" id="hierarchy-clear-device" class="text-button">Clear device</button>
      </div>
      <div class="device-search">
        <input id="hierarchy-device-search" type="search" aria-label="Find an inventory device" placeholder="Hostname, path, vendor, site or role">
        <button type="button" id="hierarchy-clear-search" class="text-button">Clear search</button>
      </div>
      <select id="hierarchy-device-picker" aria-describedby="hierarchy-device-path hierarchy-device-count"></select>
      <p id="hierarchy-device-path" class="small muted"></p>
      <p id="hierarchy-device-count" class="small muted" role="status"></p>
      <p id="inspect-hint" class="small muted">Choose a device to inspect its effective policy.</p>
      <button id="inspect-current" type="button" class="text-button" hidden>View effective policy</button>
    </div>
    <p id="hierarchy-help" class="small" role="status"></p>
  </div>`;

// A draft always has a host-validated representative member. An empty picker
// pauses editing without changing that draft or the user's chosen scope.
export const scopePickerScript = String.raw`
  let waitingFor;
  let previewPath;
  let clearedName;
  const editScope = () => waitingFor || state.target.hierarchyScope;
  const showingDevice = () => !waitingFor && (editScope() === 'device' || previewPath === state.target.group);
  const deviceName = candidate => candidate.hostname || candidate.group.split('/').at(-1);
  const pickerSearch = byId('hierarchy-device-search');
  const devicePicker = byId('hierarchy-device-picker');
  const pathPicker = byId('hierarchy-path-picker');

  function resetPicker() {
    waitingFor = previewPath = clearedName = undefined;
    pickerSearch.value = '';
  }

  function pathParts(candidate, scope) {
    return [candidate.vendor, candidate.site, candidate.role].slice(0, Object.keys(scopeNames).indexOf(scope));
  }
  const pathKey = (candidate, scope) => JSON.stringify(pathParts(candidate, scope));
  const pathLabel = (candidate, scope) => pathParts(candidate, scope).map((part, i) => i ? part : vendorName(part)).join(' › ');
  const optionFor = (label, key, selected) => {
    const option = node('option', label);
    option.value = key;
    option.selected = selected;
    return option;
  };
  function renderDevicePicker() {
    const scope = editScope();
    const device = scope === 'device';
    const query = pickerSearch.value.trim().toLowerCase();
    const selected = showingDevice() ? currentGroup() : undefined;
    const members = device || scope === 'global' ? state.groups :
      state.groups.filter(member => pathKey(member, scope) === pathKey(currentGroup(), scope));
    const choices = members.filter(member => [member.label, member.hostname].some(value => value?.toLowerCase().includes(query)));
    const pinned = selected && !choices.includes(selected);
    const display = pinned ? [selected, ...choices] : choices;
    setText('hierarchy-device-label', device ? 'Target device' : 'Preview on device (optional)');
    setText('hierarchy-clear-device', device ? 'Clear device' : 'Clear preview');
    const empty = device ? 'Choose a device…' : 'None';
    devicePicker.replaceChildren(optionFor(empty, '', !selected), ...display.map(candidate => {
      const name = deviceName(candidate);
      const label = [pinned && candidate === selected ? 'Selected outside results' : '', name, candidate.group !== name && candidate.group,
        !candidate.count && 'No eligible capture'].filter(Boolean).join(' · ');
      return optionFor(label, candidate.group, candidate === selected);
    }));
    byId('inspect-hint').hidden = !!selected;
    byId('inspect-current').hidden = !selected;
    setText('hierarchy-device-path', selected?.label || '');
    byId('hierarchy-device-path').hidden = !selected || device;
    setText('hierarchy-device-count', number(choices.length) + ' of ' + countOf(members.length, 'device') +
      (pinned ? ' · Search does not change your selection' : ''));
    byId('hierarchy-clear-search').disabled = blocked() || !pickerSearch.value;
    byId('hierarchy-clear-device').disabled = blocked() || !selected;
  }

  function renderPicker() {
    const scope = editScope();
    const named = ['vendor','site','role'].includes(scope);
    for (const key of Object.keys(scopeNames)) {
      byId('hierarchy-' + key).setAttribute('aria-pressed', String(key === scope));
    }
    byId('hierarchy-path').hidden = !named;
    if (named) {
      const choices = new Map(state.groups.map(group => [pathKey(group,scope), pathLabel(group,scope)]));
      setText('hierarchy-path-label', 'Target ' + scope);
      const active = waitingFor ? '' : pathKey(currentGroup(), scope);
      pathPicker.replaceChildren(optionFor('Choose a ' + scope + '…', '', !active), ...Array.from(choices, ([key,label]) =>
        optionFor(label, key, key === active)));
    }
    byId('hierarchy-chooser').hidden = named && !!waitingFor;
    if (!byId('hierarchy-chooser').hidden) renderDevicePicker();
    if (waitingFor) {
      const retained = clearedName ? 'Cleared ' + clearedName + '. ' : '';
      const pending = state.changes.length ? ' Your draft changes are still staged. Use Undo to revert the last change.' : '';
      setText('hierarchy-help', retained + 'Choose a ' + scope + ' to edit requirements.' + pending);
    }
  }

  function pauseEditing(scope, cleared) {
    stageThen(() => {
      resetPicker();
      waitingFor = scope;
      clearedName = cleared;
      renderState();
      (scope === 'device' ? pickerSearch : pathPicker).focus();
    });
  }

  function selectMember(candidate, scope, asPreview = false) {
    const target = targetFor(candidate, scope);
    stageThen(() => {
      resetPicker();
      if (asPreview) previewPath = candidate.group;
      if (sameTarget(target, state.target)) {
        renderState();
        if (scope === 'global' && !asPreview) byId('hierarchy-global').focus();
        else (scope === 'device' || asPreview ? devicePicker : pathPicker).focus();
      } else action('target', { target });
    });
  }

  function clearDevice() {
    if (editScope() === 'device') return pauseEditing('device', showingDevice() && deviceName(currentGroup()));
    previewPath = undefined;
    pickerSearch.value = '';
    renderState();
    pickerSearch.focus();
  }

  function showInspector() {
    if (!showingDevice() || !state.hierarchy) return;
    byId('overview').open = true;
    byId('overview-title').focus();
    byId('overview').scrollIntoView({block:'start'});
  }
  byId('inspect-current').addEventListener('click', showInspector);
  pickerSearch.addEventListener('input', renderDevicePicker);
  byId('hierarchy-clear-search').addEventListener('click', () => {
    pickerSearch.value = '';
    renderDevicePicker();
    pickerSearch.focus();
  });
  byId('hierarchy-clear-device').addEventListener('click', clearDevice);
  devicePicker.addEventListener('change', () => {
    const candidate = state.groups.find(candidate => candidate.group === devicePicker.value);
    devicePicker.value = showingDevice() ? state.target.group : '';
    if (!candidate) return clearDevice();
    selectMember(candidate, editScope(), editScope() !== 'device');
  });
  pathPicker.addEventListener('change', () => {
    const scope = editScope();
    const candidate = state.groups.find(member => pathKey(member,scope) === pathPicker.value);
    pathPicker.value = waitingFor ? '' : pathKey(currentGroup(), scope);
    if (!candidate) return pauseEditing(scope);
    selectMember(candidate, scope);
  });
  for (const scope of Object.keys(scopeNames)) {
    byId('hierarchy-' + scope).addEventListener('click', () => {
      if (scope === editScope()) return;
      if (scope === 'global') selectMember(currentGroup(),scope);
      else pauseEditing(scope);
    });
  }
`;
