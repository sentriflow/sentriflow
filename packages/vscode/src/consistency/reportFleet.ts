/** The report webview uses a single CSP nonce. Dynamic labels and paths are always text nodes. */
export const fleetCss = `
  .view-controls { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin: 14px 0; }
  .view-controls .tabs { margin: 0; }
  #fleet .facts { margin: 14px 0; }
  #fleet .filter input { min-width: min(100%, 185px); }
  #fleet .filter select { max-width: 100%; }
  #fleet .membership { max-height: none; }
  #fleet .membership li { display: flex; flex-wrap: wrap; align-items: baseline; gap: 3px 18px; padding: 10px 12px; }
  #fleet .membership li > div { flex: 1 1 230px; min-width: 0; }
  #fleet .membership .text-button { max-width: 100%; font-weight: 600; overflow-wrap: anywhere; padding: 0; }
  #fleet .membership .subtle { font-size: 12px; }
  #fleet .membership .badge { margin-right: 5px; }
  #fleet-gaps summary { padding-left: 0; }
  #fleet-info { overflow-wrap: anywhere; }
  #fleet-summary { scroll-margin-top: 12px; }
  #group-view.comparing .policy-column { display: none; }
  #group-view.comparing .majority-column { width: 48%; }
  @media (max-width: 570px) {
    #group-view.comparing tbody .majority-column { width: auto; }
    .view-controls .tabs button { padding-inline: 6px; }
  }
`;

export const fleetHtml = `
    <p id="restore-status" class="sr-only" role="status"></p>
    <div class="view-controls" id="view-controls" hidden>
      <nav class="tabs" id="hierarchy-tabs" aria-label="Policy views">
        <button type="button" id="fleet-tab" aria-controls="fleet">Fleet coverage</button>
        <button type="button" id="comparison-tab" aria-controls="group-view">Peer comparison</button>
        <button type="button" id="device-tab" aria-controls="group-view">Device details</button>
      </nav>
      <button id="undo-apply" type="button" hidden title="Restore the previous review without changing files">Undo apply</button>
    </div>
    <section id="fleet" aria-labelledby="fleet-summary" hidden>
      <h2 id="fleet-summary" tabindex="-1"></h2>
      <p id="fleet-info" class="intro" role="status"></p>
      <div class="facts" id="fleet-counts" aria-label="Policy results by device"></div>
      <div id="fleet-gaps"></div>
      <div class="row-actions">
        <p id="fleet-caption" class="subtle"></p>
        <button class="text-button" type="button" id="fleet-excluded">View excluded captures</button>
      </div>
      <div class="filter">
        <label for="fleet-query" class="sr-only">Find a device, path or setting</label>
        <input type="search" id="fleet-query" placeholder="Find a device, path or setting">
        <label for="fleet-vendor" class="sr-only">Filter by platform</label>
        <select id="fleet-vendor"></select>
        <label for="fleet-status" class="sr-only">Filter by policy result</label>
        <select id="fleet-status">
          <option value="all">All results</option>
          <option value="changed">Changed requirements</option>
          <option value="mismatched">Mismatched</option>
          <option value="any-mismatch" id="fleet-any-mismatch" disabled hidden>Any mismatch</option>
          <option value="unassessed">Unassessed</option>
          <option value="matched">Matched</option>
          <option value="unchecked">No requirements</option>
        </select>
        <button type="button" id="fleet-reset" class="text-button">Clear filters</button>
      </div>
      <p id="fleet-status-text" role="status" class="subtle"></p>
      <ul id="fleet-devices" class="membership" aria-label="Device results"></ul>
      <button type="button" id="fleet-more">Show more devices</button>
    </section>
    <p id="comparison-guide" class="intro subtle" hidden>Read-only comparison of observed settings. Policy requirements are shown separately in Fleet coverage and Device details.</p>
`;

// Each hierarchy group is a single inventory path. Keep device and setting totals separate.
// Exported for direct tests without starting VS Code.
export const fleetRowsScript = String.raw`
  function fleetRows({ report, fleet, hostnames, changedDevices, labels }) {
    const changed = new Set(changedDevices);
    const settings = new Map();
    for (const row of fleet.rows) {
      if (!settings.has(row.group)) settings.set(row.group, []);
      settings.get(row.group).push(row);
    }
    const rows = report.groups.map(({ group, vendor, checks }) => {
      const deviceId = checks[0]?.variants[0]?.devices[0]?.deviceId ?? checks[0]?.unknown[0];
      const name = hostnames && Object.hasOwn(hostnames, deviceId) && hostnames[deviceId] || group.split('/').pop();
      const rules = settings.get(group) || [];
      const unknown = rules.filter(row => row.unassessed);
      const failed = rules.filter(row => row.mismatched);
      const issues = [...unknown, ...failed];
      const bucket = unknown.length ? 'unassessed' : failed.length ? 'mismatched' : rules.length ? 'matched' : 'unchecked';
      const dimension = (issues[0] || rules[0])?.dimension;
      const delta = changed.has(group);
      const priority = issues.length ? (delta ? 0 : 1) : delta ? 2 : rules.length ? 3 : 4;
      const search = [group, name, ...rules.map(row => labels[row.dimension])].join(' ').toLowerCase();
      return { group, vendor, name, search, dimension, bucket, delta, priority, issues, count: rules.length,
        mismatchDimension: failed[0]?.dimension };
    });
    return rows.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name) || a.group.localeCompare(b.group));
  }
`;

export const fleetScript = String.raw`
  let model; // The host payload remains authoritative for toolbar actions, even in the read-only peer view.
  let view = 'review';
  let beforeApply;
  let selections = {};
  let fleetDevices = [];
  let fleetOverlap = 0;
  let fleetLimit = pageSize;
  const fleetFilterIds = ['fleet-query', 'fleet-vendor', 'fleet-status'];

  function captureSelection() {
    return {
      vendor: state.activeVendor, group: state.activeGroup, active, showingExcluded, showUndeclared,
      query: byId('query').value, status: byId('status').value, topic: byId('topic').value,
      excluded: byId('excluded-query').value,
    };
  }

  function setSelection(saved) {
    active = saved?.active;
    showingExcluded = !!saved?.showingExcluded;
    showUndeclared = !!saved?.showUndeclared;
    byId('query').value = saved?.query || '';
    byId('status').value = saved?.status || 'all';
    byId('topic').value = saved?.topic || 'all';
    byId('excluded-query').value = saved?.excluded || '';
    expanded.clear();
    pages.clear();
  }

  function comparisonState(selected) {
    const report = model.comparison;
    const group = report.groups.find(item => item.vendor === selected?.vendor && item.group === selected?.group)
      || report.groups.find(item => item.vendor === (selected?.vendor || model.activeVendor)) || report.groups[0];
    const groupPicker = report.groups.map(({vendor, group, devices}) => ({vendor, group, count: devices}));
    return { ...model, report, activeVendor: group?.vendor, activeGroup: group?.group, groupPicker,
      peerMode: true, hierarchy: undefined, retainedVendors: [], canViewNotices: !!model.canViewNotices, expected: {},
      policyMatches: {}, dimensions: [], platformExpected: {}, groupExpected: {}, readOnly: true };
  }

  function rememberSelection() {
    if (state && view !== 'fleet') selections[view] = captureSelection();
  }

  function showView(next) {
    if (view === next || !model?.fleet) return;
    rememberSelection();
    view = next;
    state = view === 'comparison' ? comparisonState(selections.comparison) : model;
    setSelection(selections[view]);
    render();
    byId(view + '-tab').focus();
  }

  function changeComparison(vendor, group) {
    state = comparisonState({vendor, group});
    setSelection();
    render();
  }

  function receiveReport(payload, newReview) {
    const previous = model;
    const changedTarget = previous && (payload.activeVendor !== previous.activeVendor || payload.activeGroup !== previous.activeGroup);
    const landing = payload.fleet && (newReview || !previous?.fleet || payload.showFleet);
    const oldView = view;
    rememberSelection();
    if (newReview) {
      selections = {};
      beforeApply = undefined;
    } else if (previous && payload.canUndoApply && (payload.showFleet || (!payload.fleet && payload.focusDimension) || !previous.canUndoApply)) {
      beforeApply = { view, selections: { ...selections },
        filters: fleetFilterIds.map(id => byId(id).value), limit: fleetLimit };
    }
    model = payload;
    let restoreFilters;
    if (payload.restoreView && beforeApply) {
      view = beforeApply.view;
      selections = beforeApply.selections;
      restoreFilters = beforeApply.filters;
      fleetLimit = beforeApply.limit;
    } else if (!model.fleet) {
      view = 'review';
      if (changedTarget || previous?.fleet) delete selections.review;
    } else if (landing) {
      if (!newReview && previous && !previous.fleet) selections.comparison = selections.review;
      delete selections.device;
      view = 'fleet';
    } else if (model.focusDimension || changedTarget) {
      if (changedTarget) delete selections.device;
      view = 'device';
    }
    if (!payload.canUndoApply) beforeApply = undefined;
    if (view === 'comparison' && !model.comparison) view = 'fleet';
    if (!model.fleet) view = 'review';
    state = view === 'comparison' ? comparisonState(selections.comparison) : model;
    if (newReview || oldView !== view || payload.restoreView || changedTarget) setSelection(selections[view]);
    if (model.fleet) {
      fleetDevices = fleetRows(model);
      const picker = byId('fleet-vendor');
      const previousVendor = picker.value;
      const all = node('option', 'All platforms');
      all.value = '';
      const vendors = Array.from(new Set(model.report.groups.map(row => row.vendor)));
      picker.replaceChildren(all, ...vendors.map(vendor => {
        const option = node('option', platformName(vendor));
        option.value = vendor;
        return option;
      }));
      if (vendors.includes(previousVendor)) picker.value = previousVendor;
      if (restoreFilters) fleetFilterIds.forEach((id, i) => byId(id).value = restoreFilters[i]);
      else if (landing) resetFleetFilters();
      fleetOverlap = fleetDevices.filter(row => row.bucket === 'unassessed' && row.mismatchDimension).length;
      const anyMismatch = byId('fleet-any-mismatch');
      anyMismatch.hidden = !fleetOverlap;
      anyMismatch.disabled = !fleetOverlap;
      anyMismatch.textContent = fleetOverlap
        ? 'Any mismatch (' + (model.fleet.mismatched + fleetOverlap).toLocaleString() + ')' : 'Any mismatch';
      if (!fleetOverlap && byId('fleet-status').value === 'any-mismatch') byId('fleet-status').value = 'all';
      const changedOption = byId('fleet-status').querySelector('[value="changed"]');
      changedOption.disabled = !model.changedDevices?.length;
      if (changedOption.disabled && byId('fleet-status').value === 'changed') byId('fleet-status').value = 'all';
    } else fleetDevices = [];
    render();
    byId('restore-status').textContent = model.restoreView ? 'Previous review restored.' : '';
    if (model.restoreView) {
      const focus = view === 'fleet' ? 'fleet-summary' : view === 'review' ? 'edit-policy' : view + '-tab';
      byId(focus).focus();
    } else if (landing && view === 'fleet') {
      byId('fleet-summary').focus({preventScroll: true});
      window.scrollTo(0, 0);
    } else if (model.focusDimension && view !== 'fleet' && !model.restoreView) {
      setSelection();
      showUndeclared = true;
      selectDimension(model.focusDimension);
    }
  }

  function renderFleetControls() {
    byId('view-controls').hidden = !model.fleet && !model.canUndoApply;
    byId('undo-apply').hidden = !model.canUndoApply;
    byId('hierarchy-tabs').hidden = !model.fleet;
    byId('comparison-tab').hidden = !model.comparison;
    byId('comparison-guide').hidden = view !== 'comparison';
    for (const id of ['fleet', 'comparison', 'device']) {
      byId(id + '-tab').setAttribute('aria-pressed', String(id === view));
    }
    byId('fleet').hidden = view !== 'fleet';
    byId('group-view').hidden = view === 'fleet';
    byId('group-view').classList.toggle('comparing', view === 'comparison');
    if (view !== 'fleet') return;
    const {fleet, report, skipped} = model;
    const eligible = fleet.devices + fleet.untargeted;
    byId('fleet-summary').textContent = ratio(fleet.devices, eligible) + ' eligible devices with requirements';
    const info = byId('fleet-info');
    const unavailable = (model.memberCount ?? eligible) - eligible;
    const gap = fleet.untargeted ? plural(fleet.untargeted, 'device') +
      (fleet.untargeted === 1 ? ' is' : ' are') + ' unchecked because no requirement applies.' : '';
    info.textContent = [
      !eligible ? 'No eligible captures. Review the coverage gaps and exclusions below.' :
      !fleet.devices ? 'No policy checks are running. Choose Edit policy… to add a requirement.' : gap,
      unavailable > 0 ? plural(unavailable, 'inventory member') + ' without an eligible capture.' : '',
      fleetOverlap ? plural(fleetOverlap, 'device') + ' under Unassessed also ' + (fleetOverlap === 1 ? 'has' : 'have') +
        ' a mismatch. Choose Any mismatch to inspect the first failing setting on each affected device.' : '',
      !fleet.untargeted && fleet.devices ? 'Only settings with an effective requirement are checked.' : '',
    ].filter(Boolean).join(' ');
    info.classList.toggle('warning', !fleet.devices || !!fleet.untargeted || unavailable > 0);
    const facts = byId('fleet-counts');
    facts.replaceChildren();
    addFact(facts, fleet.matched, 'Matched');
    addFact(facts, fleet.mismatched, 'Mismatched');
    addFact(facts, fleet.unassessed, 'Unassessed');
    addFact(facts, fleet.untargeted, 'Unchecked · no requirements');
    const gaps = byId('fleet-gaps');
    gaps.replaceChildren();
    if (fleet.gaps.length) {
      const content = node('div');
      paginate(content, fleet.gaps, impactDevice, 12, 'coverage gaps', true);
      gaps.append(disclosure(plural(fleet.gaps.length, 'coverage gap'), content));
    }
    byId('fleet-caption').textContent = [plural(fleet.rows.length, 'setting check'),
      plural(report.excluded.length, 'excluded capture'), skipped + ' skipped by filename'].join(' · ');
    byId('fleet-excluded').hidden = !report.excluded.length;
    renderFleetDevices();
  }

  function renderFleetDevices() {
    const term = byId('fleet-query').value.trim().toLowerCase();
    const status = byId('fleet-status').value;
    const vendor = byId('fleet-vendor').value;
    const anyMismatch = status === 'any-mismatch';
    const rows = fleetDevices.filter(row => (!term || row.search.includes(term)) && (!vendor || row.vendor === vendor) &&
      (status === 'all' || row.bucket === status || (status === 'changed' && row.delta) || (anyMismatch && row.mismatchDimension)));
    const names = { matched: 'Matched', mismatched: 'Mismatched', unassessed: 'Unassessed', unchecked: 'Unchecked' };
    byId('fleet-status-text').textContent = rows.length ? 'Showing ' + ratio(Math.min(fleetLimit, rows.length), rows.length) +
      (rows.length === 1 ? ' device' : ' devices') + ' · Select a device to inspect its settings.' : fleetDevices.length ? 'No devices match these filters.' : 'No eligible devices to inspect.';
    byId('fleet-reset').hidden = !term && !vendor && status === 'all';
    byId('fleet-more').hidden = rows.length <= fleetLimit;
    const list = byId('fleet-devices');
    list.hidden = !rows.length;
    list.replaceChildren(...rows.slice(0, fleetLimit).map(({name, vendor, group, bucket, dimension, mismatchDimension, issues, delta, count}) => {
      const item = node('li');
      const target = node('div');
      const focus = anyMismatch ? mismatchDimension : dimension;
      const inspect = button(name, () => send('inspectDevice', {vendor, group, dimension: focus}), 'text-button');
      inspect.setAttribute('aria-label', 'Inspect ' + name + ' · ' + group + (anyMismatch ? ' · ' + model.labels[focus] + ' mismatch' : ''));
      target.append(inspect, node('p', platformName(vendor) + ' · ' + group, 'subtle'));
      if (model.policyFilesAvailable) {
        const policy = button('Effective policy', () => send('inspectPolicy', {vendor, group, dimension: focus}), 'text-button');
        policy.setAttribute('aria-label', 'Effective policy for ' + name + ' · ' + group);
        target.append(policy);
      }
      const result = node('div');
      result.append(badge(names[bucket], issues.length ? 'warning' : bucket === 'matched' ? 'good' : ''));
      if (bucket === 'unassessed' && mismatchDimension) result.append(badge('Known mismatch', 'warning'));
      if (delta) result.append(badge('Requirement changed'));
      result.append(node('span', count ? plural(count, 'requirement') : 'No requirements', 'subtle'));
      if (issues.length) result.append(node('p', issues.map(row =>
        model.labels[row.dimension] + (row.unassessed ? ' · unassessed' : ' · mismatch')).join(' · ')));
      item.append(target, result);
      return item;
    }));
  }

  function resetFleetFilters() {
    byId('fleet-query').value = '';
    byId('fleet-vendor').value = '';
    byId('fleet-status').value = 'all';
    fleetLimit = pageSize;
  }

  for (const name of ['fleet', 'comparison', 'device']) {
    byId(name + '-tab').addEventListener('click', () => showView(name));
  }
  byId('undo-apply').addEventListener('click', () => send('undoApply'));
  byId('fleet-excluded').addEventListener('click', () => {
    showView('device');
    showingExcluded = true;
    render();
    byId('excluded-tab').focus();
  });
  for (const id of fleetFilterIds) {
    byId(id).addEventListener(id === 'fleet-query' ? 'input' : 'change', () => {
      fleetLimit = pageSize;
      renderFleetDevices();
    });
  }
  byId('fleet-reset').addEventListener('click', () => {
    resetFleetFilters();
    renderFleetDevices();
    byId('fleet-query').focus();
  });
  byId('fleet-more').addEventListener('click', () => {
    const next = fleetLimit;
    fleetLimit += pageSize;
    renderFleetDevices();
    byId('fleet-devices').children[next]?.querySelector('button').focus();
  });
`;
