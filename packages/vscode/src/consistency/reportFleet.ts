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
  .requirements { border: 1px solid var(--border); border-radius: 6px; padding: 10px 13px; margin: 8px 0 12px; overflow-wrap: anywhere; }
  .requirements .overview-heading { margin-bottom: 6px; }
  .requirements .overview-controls, .requirements select { max-width: 100%; }
  .requirements .subtle, .requirement-totals { font-size: 12px; }
  .requirement-totals { font-variant-numeric: tabular-nums; }
  .requirement-totals button { font-size: inherit; padding: 2px 6px; text-decoration: underline; text-underline-offset: 2px; }
  #fleet-status-text { overflow-wrap: anywhere; }
  .requirement-row { border-top: 1px solid var(--border); margin-top: 8px; padding-top: 8px; display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
  .requirement-row > div:first-child { min-width: 0; flex: 1 1 240px; }
  .requirement-row .tokens { margin-top: 5px; }
  .requirement-row .row-actions { max-width: 100%; }
  .requirement-row button { font-size: 12px; text-align: left; max-width: 100%; overflow-wrap: anywhere; }
  .policy-column .text-button { padding: 0; }
  @media (max-width: 570px) {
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
      <section id="fleet-requirements" class="requirements" aria-labelledby="requirements-title" hidden>
        <div class="overview-heading">
          <h3 id="requirements-title">Current policy</h3>
          <div class="overview-controls">
            <label for="fleet-setting">Setting</label>
            <select id="fleet-setting"></select>
          </div>
        </div>
        <div id="fleet-setting-results"></div>
      </section>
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
      <p id="fleet-status-text" tabindex="-1" role="status" class="subtle"></p>
      <ul id="fleet-devices" class="membership" aria-label="Device results"></ul>
      <button type="button" id="fleet-more">Show more devices</button>
    </section>
    <p id="comparison-guide" class="intro subtle" hidden>Observed values come from saved captures. Current policy shows the requirements for this peer group.</p>
`;

// Each hierarchy group is a single inventory path. Keep device and setting totals separate.
// Exported for direct tests without starting VS Code.
export const fleetRowsScript = String.raw`
  function fleetRows({ report, fleet, hostnames, changedDevices, labels }, selected) {
    const changed = new Set(selected ? [] : changedDevices);
    const settings = new Map();
    for (const row of fleet.rows) {
      if (selected && row.dimension !== selected) continue;
      if (!settings.has(row.group)) settings.set(row.group, []);
      settings.get(row.group).push(row);
    }
    // A platform without this setting is outside its denominator, never unchecked.
    const groups = selected ? report.groups.filter(group =>
      settings.has(group.group) || group.checks.some(check => check.dimension === selected)) : report.groups;
    const rows = groups.map(({ group, vendor, checks }) => {
      const deviceId = checks[0]?.variants[0]?.devices[0]?.deviceId ?? checks[0]?.unknown[0];
      const name = hostnames && Object.hasOwn(hostnames, deviceId) && hostnames[deviceId] || group.split('/').pop();
      const rules = settings.get(group) || [];
      const unknown = rules.filter(row => row.unassessed);
      const failed = rules.filter(row => row.mismatched);
      const issues = [...unknown, ...failed];
      const bucket = unknown.length ? 'unassessed' : failed.length ? 'mismatched' : rules.length ? 'matched' : 'unchecked';
      const dimension = selected || (issues[0] || rules[0])?.dimension;
      const delta = changed.has(group);
      const priority = issues.length ? (delta ? 0 : 1) : delta ? 2 : rules.length ? 3 : 4;
      const search = [group, name, ...(selected ? [labels[selected]] : rules.map(row => labels[row.dimension]))].join(' ').toLowerCase();
      return { group, vendor, name, search, dimension, bucket, delta, priority, issues, rules, count: rules.length,
        mismatchDimension: failed[0]?.dimension };
    });
    return rows.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name) || a.group.localeCompare(b.group));
  }
`;

export const fleetScript = String.raw`
  let model; // The host payload remains authoritative for toolbar actions, even in the peer view.
  let view = 'review';
  let beforeApply;
  let selections = {};
  let fleetDevices = [];
  let settingDevices = [];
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
    const peer = model.peerPolicy?.peers.find(item => item.vendor === group?.vendor && item.group === group?.group);
    return { ...model, report, activeVendor: group?.vendor, activeGroup: group?.group, groupPicker, peer,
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
    setSelection({active});
    render();
  }

  function sameSelector(rule, selector) {
    return ['vendor', 'site', 'role', 'path'].every(key => rule[key] === selector[key]);
  }

  function peerFor(path, dimension, selector) {
    const peers = model.peerPolicy?.peers;
    // The selected member can lack eligible evidence in this comparison.
    // Fall back only to a peer with the same declaration.
    return peers?.find(peer => peer.paths.includes(path)) || (selector && peers?.find(peer =>
      peer.settings.some(item => item.dimension === dimension && item.rules.some(rule => sameSelector(rule, selector)))));
  }

  function peerSelection({vendor, group, settings}, dimension) {
    const declared = settings.some(item => item.dimension === dimension && item.rules.length);
    return { vendor, group, active: dimension, showUndeclared: !declared };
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
      if (model.appliedTarget && (model.focusDimension || !selections.fleet)) {
        const target = model.appliedTarget;
        selections.fleet = { active: target.dimension };
        const peer = peerFor(target.group, target.dimension, target.selector);
        if (peer) selections.comparison = peerSelection(peer, target.dimension);
      }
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
    if (landing || newReview || oldView !== view || payload.restoreView || changedTarget) setSelection(selections[view]);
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
    } else fleetDevices = [];
    render();
    byId('restore-status').textContent = model.restoreView ? 'Previous review restored.' : '';
    if (model.restoreView) {
      const focus = view === 'fleet' ? 'fleet-summary' : view === 'review' ? 'edit-policy' : view + '-tab';
      byId(focus).focus();
    } else if (landing && view === 'fleet') {
      byId('fleet-summary').focus({preventScroll: true});
      window.scrollTo(0, 0);
      if (model.appliedTarget && model.focusDimension) {
        byId('fleet-setting-results').querySelector('.requirement-row')?.scrollIntoView({block:'nearest'});
      }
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
    if (view !== 'fleet') return;
    const {fleet, report, skipped} = model;
    const eligible = fleet.devices + fleet.untargeted;
    byId('fleet-summary').textContent = 'Whole policy · ' + ratio(fleet.devices, eligible) + ' eligible devices with requirements';
    const info = byId('fleet-info');
    const unavailable = (model.memberCount ?? eligible) - eligible;
    const gap = fleet.untargeted ? plural(fleet.untargeted, 'device') +
      (fleet.untargeted === 1 ? ' is' : ' are') + ' unchecked because no requirement applies.' : '';
    info.textContent = [
      !eligible ? 'No eligible captures. Review the coverage gaps and exclusions below.' :
      !fleet.devices && model.peerPolicy?.settings.some(item => item.unavailable)
        ? 'No eligible captures for the configured requirements. Review the coverage gaps below.' :
      !fleet.devices ? 'No policy checks are running. Choose Edit policy… to add a requirement.' : gap,
      unavailable > 0 ? plural(unavailable, 'inventory member') + ' without an eligible capture.' : '',
      fleetOverlap ? plural(fleetOverlap, 'device') + ' under Unassessed also ' + (fleetOverlap === 1 ? 'has' : 'have') +
        ' a mismatch. Choose Whole policy and Any mismatch to inspect these devices.' : '',
      !fleet.untargeted && fleet.devices ? 'Only settings with an effective requirement are checked.' : '',
    ].filter(Boolean).join(' ');
    info.classList.toggle('warning', !fleet.devices || !!fleet.untargeted || unavailable > 0);
    const facts = byId('fleet-counts');
    facts.replaceChildren();
    addFact(facts, fleet.matched, 'Matched');
    addFact(facts, fleet.mismatched, 'Mismatched');
    addFact(facts, fleet.unassessed, 'Unassessed');
    addFact(facts, fleet.untargeted, 'Unchecked · no requirements');
    renderFleetRequirements();
    const gaps = byId('fleet-gaps');
    gaps.replaceChildren();
    if (fleet.gaps.length) {
      const content = node('div');
      paginate(content, fleet.gaps, impactDevice, 12, 'coverage gaps', true);
      gaps.append(disclosure(plural(fleet.gaps.length, 'coverage gap'), content));
    }
    byId('fleet-caption').textContent = ['Whole policy', plural(fleet.rows.length, 'setting check'),
      plural(report.excluded.length, 'excluded capture'), skipped + ' skipped by filename'].join(' · ');
    byId('fleet-excluded').hidden = !report.excluded.length;
    renderFleetDevices();
  }

  function peerSetting(dimension) {
    return state.peer?.settings.find(setting => setting.dimension === dimension);
  }

  function effectiveCount(rule) {
    return rule.matched + rule.mismatched + rule.unassessed;
  }

  function ruleLabel(rule) {
    const name = [exportSources[rule.scope], platformName(rule.vendor), rule.site, rule.role, rule.path];
    if (rule.enforced) name.push('Enforced');
    return name.filter(Boolean).join(' · ');
  }

  function isAppliedRule(rule, dimension) {
    const target = model.appliedTarget;
    return target?.dimension === dimension && (target.hierarchyScope || 'device') === rule.scope &&
      (target.selector ? sameSelector(rule, target.selector) : target.group === rule.representative);
  }

  function policyTotals(setting, outside = 0, rule) {
    const totals = node('div', undefined, 'status-line requirement-totals');
    const counts = rule || setting;
    const empty = !effectiveCount(counts) && !counts.unchecked;
    if (empty && counts.unavailable) totals.append(node('span', rule ? '0 eligible devices using this requirement' : '0 eligible devices', 'warning'));
    else for (const key of ['matched', 'mismatched', 'unassessed', 'unchecked']) {
      if (!counts[key] && (counts.unavailable || key !== 'matched')) continue;
      const label = counts[key].toLocaleString() + ' ' + key + (key === 'unchecked' ? ' · no requirement' : '');
      const issue = key === 'mismatched' || key === 'unassessed';
      if (view === 'fleet' && counts[key]) {
        const link = button(label, () => {
          resetFleetFilters();
          selections.fleet = {active:setting.dimension, rule};
          byId('fleet-status').value = key;
          renderFleetDevices();
          byId('fleet-status-text').focus();
        }, issue ? 'warning' : 'text-button');
        link.setAttribute('aria-label', 'Show ' + label + ' · ' + model.labels[setting.dimension] +
          (rule ? ' · ' + ruleLabel(rule) : ''));
        totals.append(link);
      } else totals.append(issue ? badge(label, 'warning') : node('span', label, key === 'unchecked' ? 'subtle' : ''));
    }
    if (counts.unavailable) totals.append(node('span', plural(counts.unavailable, 'member') + ' without an eligible capture', 'warning'));
    if (outside) totals.append(node('span', outside.toLocaleString() + ' outside policy coverage', 'subtle'));
    return totals;
  }

  function peerOutside() {
    return activeGroup().devices - state.peer.paths.length;
  }

  function policyCell(cell, setting) {
    if (!setting?.rules.length) {
      if (setting && peerOutside()) cell.append(policyTotals(setting, peerOutside()));
      else cell.append(node('span', state.peer?.paths.length ? 'Unchecked · no requirement' : 'Outside policy coverage', 'subtle'));
      return;
    }
    const {dimension, rules} = setting;
    cell.append(policyTotals(setting, peerOutside()));
    const effective = rules.filter(effectiveCount);
    if (effective.length === 1) cell.append(node('p', ruleLabel(effective[0]), 'subtle'));
    if (effective.length && effective.every(rule => same(rule.expected, effective[0].expected))) {
      cell.append(valuesBlock(dimension, effective[0].expected, true));
    } else if (effective.length) cell.append(node('p', 'Requirements vary by scope', 'subtle'));
    if (rules.length > 1) {
      const inspect = button('View ' + plural(rules.length, 'requirement'), () => selectDimension(dimension), 'text-button');
      inspect.setAttribute('aria-label', inspect.textContent + ' for ' + state.labels[dimension]);
      cell.append(inspect);
    }
  }

  function requirementRow(rule, setting) {
    const {dimension} = setting;
    const row = node('div', undefined, 'requirement-row');
    const title = node('div', undefined, 'status-line');
    const source = ruleLabel(rule);
    title.append(node('strong', source));
    if (rule.overridden) title.append(badge(rule.overridden.toLocaleString() + ' overridden', 'warning'));
    if (rule.blocked) title.append(badge(rule.blocked.toLocaleString() + ' blocked by enforcement', 'warning'));
    const info = node('div');
    info.append(title, valuesBlock(dimension, rule.expected, true));
    if (setting.rules.length > 1) {
      info.append(effectiveCount(rule) || rule.unavailable ? policyTotals(setting, 0, rule)
        : node('p', 'Does not take effect on any of these devices.', 'warning'));
    } else if (rule.unavailable && setting.unchecked && !effectiveCount(rule)) {
      info.append(node('p', '0 eligible devices using this requirement', 'warning'));
    }
    row.append(info);
    const actions = node('div', undefined, 'row-actions');
    const vendor = rule.vendor || rule.representativeVendor || model.report.groups.find(item => item.group === rule.representative)?.vendor;
    if (view === 'fleet' && model.comparison) {
      const path = isAppliedRule(rule, dimension) ? model.appliedTarget.group : rule.representative;
      const peer = peerFor(path, dimension, rule);
      if (peer) {
        const compare = button('Compare peers · ' + (peer.group || platformName(peer.vendor)), () => {
          selections.comparison = peerSelection(peer, dimension);
          showView('comparison');
          focusDetail();
        });
        compare.setAttribute('aria-label', 'Compare peers for ' + state.labels[dimension] + ' · ' + source + ' · ' + peer.group);
        actions.append(compare);
      }
    }
    if (vendor && model.policyFilesAvailable && model.report.groups.length) {
      const edit = button('Edit requirement…', () => send('editRequirement',
        {vendor, group:rule.representative, dimension, hierarchyScope:rule.scope}), 'text-button');
      edit.setAttribute('aria-label', 'Edit requirement for ' + state.labels[dimension] + ' · ' + source);
      actions.append(edit);
    }
    if (actions.childNodes.length) row.append(actions);
    return row;
  }

  function renderRequirements(container, setting) {
    const {dimension, rules} = setting;
    container.replaceChildren(policyTotals(setting, view === 'comparison' ? peerOutside() : 0));
    if (!rules.length) return;
    const selected = rules.find(rule => isAppliedRule(rule, dimension));
    const ordered = selected ? [selected, ...rules.filter(rule => rule !== selected)] : rules;
    const list = node('div');
    paginate(list, ordered, rule => requirementRow(rule, setting), 4, 'requirements');
    container.append(list);
  }

  function canProposeVariant() {
    return !!(state.readOnly && state.policyFilesAvailable && state.peer?.paths.length);
  }

  function proposeButton(dimension, variant, label) {
    const {activeVendor:vendor, activeGroup:group} = state;
    const propose = button('Use in policy…', () => send('proposeVariant', {vendor, group, dimension, variant}));
    propose.title = 'Choose a scope and review the proposed requirement before applying it.';
    propose.setAttribute('aria-label', 'Use in policy · ' + (label || absenceLabel(dimension, false)));
    return propose;
  }

  function updateFleetFilters() {
    const selected = selections.fleet?.active;
    const status = byId('fleet-status');
    const anyMismatch = byId('fleet-any-mismatch');
    anyMismatch.hidden = anyMismatch.disabled = !!selected || !fleetOverlap;
    anyMismatch.textContent = fleetOverlap
      ? 'Any mismatch (' + (model.fleet.mismatched + fleetOverlap).toLocaleString() + ')' : 'Any mismatch';
    const changed = status.querySelector('[value="changed"]');
    changed.hidden = changed.disabled = !!selected || !model.changedDevices?.length;
    if ((changed.disabled && status.value === 'changed') || (anyMismatch.disabled && status.value === 'any-mismatch')) status.value = 'all';
  }

  function renderFleetRequirements() {
    const selected = selections.fleet?.active;
    const settings = model.peerPolicy?.settings.filter(item => item.rules.length || item.dimension === selected) || [];
    byId('fleet-requirements').hidden = !settings.length;
    const picker = byId('fleet-setting');
    const all = node('option', 'Whole policy');
    all.value = '';
    picker.replaceChildren(all, ...settings.map(({dimension}) => {
      const option = node('option', model.labels[dimension]);
      option.value = dimension;
      return option;
    }));
    const setting = selected === undefined ? settings[0] : settings.find(item => item.dimension === selected);
    picker.value = setting?.dimension || '';
    const results = byId('fleet-setting-results');
    if (setting) {
      const previous = selections.fleet?.rule;
      const rule = previous && selected === setting.dimension && setting.rules.find(item => sameSelector(item,previous));
      selections.fleet = {active:setting.dimension, rule};
      settingDevices = fleetRows(model, setting.dimension);
      renderRequirements(results, setting);
    } else {
      selections.fleet = {active:''};
      settingDevices = [];
      results.replaceChildren(node('p', 'Each device appears once. Choose a setting to see its requirements and device results.', 'subtle'));
    }
    updateFleetFilters();
  }

  function renderFleetDevices() {
    const term = byId('fleet-query').value.trim().toLowerCase();
    const status = byId('fleet-status').value;
    const vendor = byId('fleet-vendor').value;
    const anyMismatch = status === 'any-mismatch';
    const {active:selected, rule} = selections.fleet || {};
    const all = selected ? settingDevices : fleetDevices;
    const paths = rule && new Set(rule.effectivePaths);
    // A DNS failure must not satisfy a search for a Syslog mismatch.
    const matchedRule = rules => term && rules.find(item => model.labels[item.dimension].toLowerCase().includes(term) &&
      (status === 'all' || status === 'changed' || item[anyMismatch ? 'mismatched' : status]));
    const rows = all.filter(row => {
      if ((vendor && row.vendor !== vendor) || (paths && !paths.has(row.group))) return false;
      if (!(status === 'all' || row.bucket === status || (status === 'changed' && row.delta) || (anyMismatch && row.mismatchDimension))) return false;
      if (!term || row.group.toLowerCase().includes(term) || row.name.toLowerCase().includes(term)) return true;
      return selected ? row.search.includes(term) : matchedRule(row.rules);
    });
    const names = { matched: 'Matched', mismatched: 'Mismatched', unassessed: 'Unassessed', unchecked: 'Unchecked' };
    const scope = (selected ? model.labels[selected] : 'Whole policy') + (rule ? ' · ' + ruleLabel(rule) : '');
    byId('fleet-status-text').textContent = scope + ' · ' + (rows.length ? 'Showing ' + ratio(Math.min(fleetLimit, rows.length), rows.length) +
      (rows.length === 1 ? ' device' : ' devices') + ' · Select a device to inspect its settings.' : all.length ? 'No devices match these filters.' : 'No eligible devices to inspect.');
    byId('fleet-reset').hidden = !term && !vendor && status === 'all' && !rule;
    byId('fleet-more').hidden = rows.length <= fleetLimit;
    const list = byId('fleet-devices');
    list.hidden = !rows.length;
    list.replaceChildren(...rows.slice(0, fleetLimit).map(({name, vendor, group, bucket, dimension, mismatchDimension, issues, rules, delta, count}) => {
      const item = node('li');
      const target = node('div');
      const labelMatch = matchedRule(rules);
      const focus = labelMatch ? labelMatch.dimension : anyMismatch ? mismatchDimension : dimension;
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
      result.append(node('span', count ? plural(count, 'requirement') : selected ? 'No requirement for this setting' : 'No requirements', 'subtle'));
      if (issues.length) result.append(node('p', issues.map(row =>
        model.labels[row.dimension] + (row.unassessed ? ' · unassessed' : ' · mismatch')).join(' · ')));
      item.append(target, result);
      return item;
    }));
  }

  function resetFleetFilters() {
    if (selections.fleet?.rule) selections.fleet = {active:selections.fleet.active};
    byId('fleet-query').value = '';
    byId('fleet-vendor').value = '';
    byId('fleet-status').value = 'all';
    fleetLimit = pageSize;
  }

  for (const name of ['fleet', 'comparison', 'device']) {
    byId(name + '-tab').addEventListener('click', () => showView(name));
  }
  byId('fleet-setting').addEventListener('change', event => {
    selections.fleet = { active: event.target.value };
    resetFleetFilters();
    renderFleetRequirements();
    renderFleetDevices();
  });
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
