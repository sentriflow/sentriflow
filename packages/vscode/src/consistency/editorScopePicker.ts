import { editorScopeNames, editorScopes } from './editorHierarchy';

export const scopePickerHtml = `
  <div id="hierarchy-field" class="field" hidden>
    <div class="bar">
      <div>Editing <strong id="hierarchy-context"></strong></div>
      <div class="actions">
        <button id="hierarchy-change-site" type="button" class="text-button">Change site</button>
        <button id="hierarchy-all-sites" type="button" class="text-button">All sites</button>
      </div>
    </div>
    <div class="bar">
      <h3 id="hierarchy-title">Edit scope</h3>
      <span id="hierarchy-site-draft" class="small"></span>
    </div>
    <div id="hierarchy-picker" class="scope-picker" role="group" aria-labelledby="hierarchy-title" aria-describedby="hierarchy-help">
      ${editorScopes.map(scope => `<button id="hierarchy-${scope}" type="button" aria-pressed="false">${editorScopeNames[scope]}</button>`).join('')}
    </div>
    <div id="hierarchy-path" class="field" hidden>
      <label for="hierarchy-path-picker" id="hierarchy-path-label">Target</label>
      <input id="hierarchy-path-search" type="search" aria-label="Search paths" placeholder="Platform, site or role">
      <select id="hierarchy-path-picker" aria-describedby="hierarchy-path-count"></select>
      <p id="hierarchy-path-count" class="small muted" role="status"></p>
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
    <div id="hierarchy-setting" class="field" hidden>
      <label for="hierarchy-setting-picker">Supported setting</label>
      <select id="hierarchy-setting-picker" aria-describedby="hierarchy-help"></select>
    </div>
  </div>`;

// A draft always has a host-validated representative member. An empty picker
// pauses editing without changing that draft or the user's chosen scope.
export const scopePickerScript = String.raw`
  let selectedSite;
  let siteDimension;
  let unavailablePath;
  let unsupported;
  let waitingFor;
  let previewPath;
  let clearedName;
  const editScope = () => waitingFor || state.target.hierarchyScope;
  const showingDevice = () => !waitingFor && (editScope() === 'device' || previewPath === state.target.group);
  const deviceName = candidate => candidate.hostname || candidate.group.split('/').at(-1);
  const pickerSearch = byId('hierarchy-device-search');
  const devicePicker = byId('hierarchy-device-picker');
  const pathSearch = byId('hierarchy-path-search');
  const settingPicker = byId('hierarchy-setting-picker');
  const pathPicker = byId('hierarchy-path-picker');

  function resetPicker() {
    waitingFor = previewPath = clearedName = unavailablePath = unsupported = undefined;
    pathSearch.value = '';
    pickerSearch.value = '';
  }

  function pathParts(candidate, scope) {
    return [candidate.vendor, candidate.site, candidate.role].slice(0, Object.keys(scopeNames).indexOf(scope));
  }
  const pathKey = (candidate, scope) => JSON.stringify(pathParts(candidate, scope));
  const pathLabel = (candidate, scope) => pathParts(candidate, scope).map((part, i) => i ? part : vendorName(part)).join(' › ');
  const inSite = member => !selectedSite || (selectedSite.vendor === member.vendor && selectedSite.site === member.site);
  const localScope = scope => ['site', 'role', 'device'].includes(scope);
  const fullPath = (member, scope) => scope === 'device' ? pathLabel(member, 'role') + ' › ' + member.group :
    scope === 'global' ? 'Global' : pathLabel(member, scope);

  function clearSite() {
    selectedSite = siteDimension = undefined;
  }

  function rememberSite(member, scope, dimension) {
    if (scope === 'vendor' && selectedSite?.vendor !== member.vendor) clearSite();
    if (!localScope(scope)) return;
    if (!inSite(member)) clearSite();
    selectedSite = {vendor:member.vendor, site:member.site};
    if (scope === 'site') siteDimension = dimension;
  }

  // Only a deliberate target change may establish a parent. The host also
  // sends a representative device for broad rules and after a failed reload.
  function syncPicker(message, action) {
    const {target, groups} = message;
    const scope = target.hierarchyScope;
    const fresh = !state || state.version !== message.version || ['hierarchy','import','new'].includes(action);
    if (fresh || message.version !== 3) {
      resetPicker();
      clearSite();
    }
    if (message.version !== 3) return;
    const member = groups.find(entry => entry.vendor === target.vendor && entry.group === target.group);
    if (!action && message.waitingFor && !message.inventoryRefresh) {
      resetPicker();
      clearSite();
      waitingFor = message.waitingFor;
      const filter = groups.find(group => group.group === message.siteGroup);
      if (filter) rememberSite(filter, 'site', target.dimension);
      if (waitingFor === 'global' && member) {
        unsupported = {candidate:member, dimension:target.dimension, choices:globalSettings(member.vendor, groups)};
      }
      return;
    }
    if (action === 'reload' || message.inventoryRefresh || message.targetUnavailable) {
      const missing = selectedSite && !groups.some(inSite);
      if (missing || message.targetUnavailable || unsupported) {
        const paused = fresh ? 'site' : editScope();
        const previous = fresh ? undefined : missing && (waitingFor || !localScope(paused))
          ? pathLabel(selectedSite, 'site') : fullPath(unsupported?.candidate || currentGroup(), paused);
        resetPicker();
        unavailablePath = previous;
        waitingFor = paused === 'global' ? 'site' : paused;
        if (missing) clearSite();
      }
      return;
    }
    const jump = !action && (message.explicitTarget || state && !sameTarget(state.target, target));
    if (jump || (action === 'undo' && !waitingFor && !sameTarget(state.target, target))) {
      resetPicker();
      if (jump && !message.explicitTarget && localScope(scope)) waitingFor = scope;
      else rememberSite(member, scope, target.dimension);
    } else if (action === 'target' && !previewPath) {
      rememberSite(member, scope, target.dimension);
    } else if (fresh && localScope(scope)) {
      waitingFor = scope;
    }
    if (!waitingFor && scope === 'site' && selectedSite) siteDimension = target.dimension;
  }

  const globalSettings = (vendor, groups = state.groups) => {
    const vendors = [...new Set(groups.map(group => group.vendor))];
    return labels.capabilities[vendor].filter(key => vendors.every(vendor => labels.capabilities[vendor].includes(key)));
  };

  const pickerSettings = (candidate, scope) => scope === 'global' ? globalSettings(candidate.vendor) : labels.capabilities[candidate.vendor];

  const targetFor = (candidate, scope, dimension = state.target.dimension) => {
    const choices = pickerSettings(candidate, scope);
    return { ...state.target, vendor: candidate.vendor, group: candidate.group, hierarchyScope: scope,
      dimension: choices.includes(dimension) ? dimension : undefined };
  };

  const matchesQuery = query => {
    const terms = query.trim().toLowerCase().split(/\s+/);
    return text => {
      const lower = text.toLowerCase();
      return terms.every(term => lower.includes(term));
    };
  };

  const optionFor = (label, key, selected) => {
    const option = node('option', label);
    option.value = key;
    option.selected = selected;
    return option;
  };
  function renderDevicePicker() {
    const scope = editScope();
    const device = scope === 'device';
    const matches = matchesQuery(pickerSearch.value);
    const selected = showingDevice() ? currentGroup() :
      unsupported && state.groups.find(group => group.group === unsupported.candidate.group);
    const parent = device || scope === 'global' ? undefined : pathKey(currentGroup(), scope);
    const members = state.groups.filter(member => inSite(member) && (!parent || pathKey(member, scope) === parent));
    const choices = members.filter(member => matches(fullPath(member, 'device') + ' ' + deviceName(member)));
    const pinned = selected && !choices.includes(selected);
    const display = pinned ? [selected, ...choices] : choices;
    setText('hierarchy-device-label', device ? 'Target device' : 'Preview on device (optional)');
    setText('hierarchy-clear-device', device ? 'Clear device' : 'Clear preview');
    const empty = device ? 'Choose a device…' : 'None';
    devicePicker.replaceChildren(optionFor(empty, '', !selected), ...display.map(candidate => {
      const name = deviceName(candidate);
      const label = [pinned && candidate === selected ? 'Selected outside results' : '', pathLabel(candidate, 'role'),
        name, candidate.group !== name && candidate.group,
        !candidate.count && 'No eligible capture'].filter(Boolean).join(' · ');
      return optionFor(label, candidate.group, candidate === selected);
    }));
    byId('inspect-hint').hidden = !!selected;
    byId('inspect-current').hidden = !showingDevice();
    setText('hierarchy-device-path', selected?.label || '');
    byId('hierarchy-device-path').hidden = !selected || device;
    setText('hierarchy-device-count', number(choices.length) + ' of ' + countOf(members.length, 'device') +
      (pinned ? ' · Search does not change your selection' : ''));
    byId('hierarchy-clear-search').disabled = blocked() || !pickerSearch.value;
    byId('hierarchy-clear-device').disabled = blocked() || !selected;
  }

  function renderPaths() {
    const scope = editScope();
    const choices = new Map();
    const matches = matchesQuery(pathSearch.value);
    for (const group of state.groups) {
      if (scope === 'role' && !inSite(group)) continue;
      const key = pathKey(group, scope);
      if (!choices.has(key)) {
        const path = pathLabel(group, scope);
        choices.set(key, {path, label:scope === 'role' && selectedSite ? group.role : path});
      }
    }
    const active = unsupported ? pathKey(unsupported.candidate, scope) : waitingFor ? '' : pathKey(currentGroup(), scope);
    const results = [...choices].filter(([,choice]) => matches(choice.path));
    const pinned = active && choices.has(active) && !matches(choices.get(active).path);
    setText('hierarchy-path-label', 'Target ' + scope);
    pathSearch.placeholder = scope === 'role' ? 'Platform, site or role' : scope === 'site' ? 'Platform or site' : 'Platform';
    pathPicker.replaceChildren(optionFor('Choose a ' + scope + '…', '', !active),
      ...(pinned ? [optionFor('Selected outside results · ' + choices.get(active).path, active, true)] : []),
      ...results.map(([key,choice]) => optionFor(choice.label, key, key === active)));
    const location = selectedSite && scope === 'role' ? ' in ' + selectedSite.site : '';
    setText('hierarchy-path-count', number(results.length) + ' of ' + countOf(choices.size, scope) + location +
      (pinned ? ' · Search does not change your selection' : ''));
  }

  function renderPicker() {
    const scope = editScope();
    const named = ['vendor','site','role'].includes(scope);
    const context = selectedSite ? pathLabel(selectedSite, 'site') : 'All sites';
    const broad = scope === 'global' ? 'Global · all sites' : scope === 'vendor' && !waitingFor ? vendorName(state.target.vendor) + ' · all sites' : '';
    setText('hierarchy-context', broad ? broad + (selectedSite ? ' · Filter: ' + context : '') : context);
    byId('hierarchy-change-site').hidden = byId('hierarchy-all-sites').hidden = !selectedSite;
    const draft = selectedSite && state.changes.find(({selector, dimension}) =>
      selector && inSite(selector) && !selector.role && !selector.path && dimension === siteDimension);
    const addresses = draft?.after?.length && ['ntp','dns','syslog'].includes(siteDimension);
    setText('hierarchy-site-draft', draft ? 'Site draft · ' + (addresses ? countOf(draft.after.length, 'address', 'addresses') : settingName(siteDimension)) : '');
    for (const key of Object.keys(scopeNames)) {
      byId('hierarchy-' + key).setAttribute('aria-pressed', String(key === scope));
    }
    byId('hierarchy-path').hidden = !named;
    if (named) renderPaths();
    byId('hierarchy-chooser').hidden = !!waitingFor && scope !== 'device';
    if (!byId('hierarchy-chooser').hidden) renderDevicePicker();
    byId('hierarchy-setting').hidden = !unsupported;
    if (unsupported) {
      setText('hierarchy-help', settingName(unsupported.dimension) + ' is unavailable at ' +
        fullPath(unsupported.candidate, scope) + '. Choose a supported setting.');
      settingPicker.replaceChildren(optionFor('Choose a setting…', '', true),
        ...unsupported.choices.map(key => optionFor(settingName(key), key, false)));
    } else if (waitingFor) {
      const retained = unavailablePath ? 'No longer available: ' + unavailablePath + '. ' : clearedName ? 'Cleared ' + clearedName + '. ' : '';
      const pending = state.changes.length ? ' Your draft changes are still staged.' : '';
      setText('hierarchy-help', retained + 'Choose a ' + scope + ' to edit requirements.' + pending);
    }
  }

  function rememberPicker() {
    post('picker', {waitingFor, siteGroup:selectedSite && state.groups.find(inSite)?.group});
  }

  function pauseEditing(scope, cleared, allSites = false) {
    stageThen(() => {
      resetPicker();
      if (allSites || scope === 'site') clearSite();
      waitingFor = scope;
      clearedName = cleared;
      rememberPicker();
      renderState();
      (scope === 'device' ? pickerSearch : pathSearch).focus();
    });
  }

  function selectMember(candidate, scope, asPreview = false, dimension = state.target.dimension) {
    const choices = pickerSettings(candidate, scope);
    stageThen(() => {
      resetPicker();
      if (!choices.includes(dimension)) {
        waitingFor = scope;
        unsupported = {candidate, dimension, choices};
        rememberSite(candidate, scope);
        rememberPicker();
        renderState();
        settingPicker.focus();
        return;
      }
      const target = targetFor(candidate, scope, dimension);
      if (asPreview) previewPath = candidate.group;
      if (sameTarget(target, state.target)) {
        if (!asPreview) { rememberSite(candidate, scope, dimension); rememberPicker(); }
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
  pathSearch.addEventListener('input', renderPaths);
  byId('hierarchy-change-site').addEventListener('click', () => pauseEditing('site'));
  byId('hierarchy-all-sites').addEventListener('click', () => {
    const scope = editScope();
    if (localScope(scope)) pauseEditing(scope, undefined, true);
    else stageThen(() => {
      clearSite();
      if (!waitingFor) resetPicker();
      rememberPicker();
      renderState();
    });
  });
  settingPicker.addEventListener('change', () => {
    if (unsupported?.choices.includes(settingPicker.value)) selectMember(unsupported.candidate, editScope(), false, settingPicker.value);
  });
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
      else if (scope === 'site' && selectedSite) selectMember(state.groups.find(inSite), scope, false, siteDimension);
      else pauseEditing(scope);
    });
  }
`;
