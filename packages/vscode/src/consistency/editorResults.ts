/** Result panels share the editor's nonce-protected script and construct DOM nodes from display data. */
export const resultsCss = `
  #overview { margin-top: 12px; }
  #overview > summary { padding: 8px 10px; font-weight: 600; }
  #overview-group { padding: 0 10px 6px; }
  .overview-line { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 3px 10px; align-items: baseline; padding: 6px 10px; border-top: 1px solid var(--border); }
  .overview-line button { padding: 0; min-height: 22px; text-align: left; justify-self: start; font-weight: 600; }
  .overview-line .detail { grid-column: 1/-1; min-width: 0; }
  .overview-line.selected { background: var(--surface); border-left: 2px solid var(--focus); padding-left: 8px; }
  #counts { width: 100%; table-layout: fixed; margin-top: 5px; border-collapse: collapse; font-size: 12px; }
  #counts th, #counts td { padding: 2px 1px; text-align: center; vertical-align: middle; }
  #counts th:first-child { width: 30%; text-align: left; }
  #counts thead { border-bottom: 1px solid var(--border); }
  #counts tbody th { font-weight: normal; color: var(--muted); }
  #counts button { font-size: 13px; min-height: 23px; padding: 1px 3px; font-weight: 600; font-variant-numeric: tabular-nums; }
  #counts button[aria-pressed=true] { background: var(--hover); outline: 1px solid var(--focus); }
  #result-context, #policy-gaps { margin-top: 6px; }
  #vty-alert { margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--border); }
  #vty-alert button, .acl-link { padding: 2px 4px; text-align: left; min-height: 23px; }
  #delta { display: flex; gap: 2px 8px; flex-wrap: wrap; }
  #delta button { padding: 1px 2px; font-size: 12px; }
  @media (max-width: 380px) {
    .overview-line:not(.device-setting) { grid-template-columns: minmax(0, 1fr); }
    #counts button { padding-inline: 1px; }
  }
`;

export const resultsScript = String.raw`
  const isFingerprint = value => /^sha256(?:\+(?:hostname|fields|hostname\+fields))?:[a-f0-9]{64}$/.test(value);
  const displayValue = value => {
    if (/^(group|user|host) v3 (priv|auth|noauth)$/.test(value)) {
      const level = value.endsWith(' priv') ? 'authPriv' : value.endsWith(' auth') ? 'authNoPriv' : 'noAuthNoPriv';
      return value + ' (' + level + ')';
    }
    if (!isFingerprint(value)) return value;
    const [mode, digest] = value.split(':');
    const names = { sha256:'Exact', 'sha256+hostname':'Ignore hostname', 'sha256+fields':'Ignore fields', 'sha256+hostname+fields':'Ignore hostname and fields' };
    return names[mode] + ' · ' + digest.slice(0, 12);
  };
  let selectedOnly = false;
  let comparisonSide = 'after';
  const resultFilter = byId('filter');
  function inspect(setting, key, side = 'after') {
    selectedOnly = setting;
    comparisonSide = side;
    // VTY filters inspect the binding itself, independently of the policy outcome.
    resultFilter.value = !setting && key.startsWith('vty-') ? 'all' : key;
    byId('search').value = '';
    filterDevices();
    resultFilter.focus();
  }
  byId('policy-scope').addEventListener('click', () => inspect(false, resultFilter.value));
  byId('setting-scope').addEventListener('click', () => inspect(true, resultFilter.value));
  resultFilter.addEventListener('change', () => {
    comparisonSide = 'after';
    if (resultFilter.value.startsWith('vty-')) selectedOnly = true;
  });
  function policyRow(row) {
    if (row.issueSetting) {
      return { ...row, observed: row.issueObserved, expected: row.issueExpected, vtyIssues: undefined };
    }
    // An unchecked form field cannot account for a device's policy status.
    if (row.expected === undefined) {
      return { ...row, lines: [], observed: undefined, reason: undefined, vtyIssues: undefined };
    }
    return row;
  }
  function scopedRows(impact, setting) {
    // The JSON bridge omits undefined properties. Never carry draft values into a before result.
    const base = comparisonSide === 'before' ? impact.rows.map(({deviceId, hostname, group, vendor, vtyIssues,
      before, after, settingBefore, settingAfter, prior}) => ({
      deviceId, hostname, group, vendor, vtyIssues, before, after, settingBefore, settingAfter, ...prior,
    })) : impact.rows;
    if (!setting) return base.map(policyRow);
    return base.filter(row => labels.capabilities[row.vendor]?.includes(state.target.dimension))
      .map(row => ({ ...row, before:row.settingBefore, after:row.settingAfter, lines:row.settingLines,
        reason:row.settingReason, issueSetting:undefined, otherIssues:undefined }));
  }
  function visibleRows(impact) {
    return scopedRows(impact, selectedOnly);
  }

  const assigned = counts => counts.matched + counts.mismatched + counts.unassessed;
  function coverageText(counts) {
    const covered = assigned(counts);
    const total = covered + counts.untargeted;
    if (!total) return 'No eligible devices. Check your selection.';
    if (!covered) return 'No devices have requirements. All ' + number(total) + ' are unchecked.';
    const unchecked = counts.untargeted ? ' · ' + number(counts.untargeted) + ' unchecked' : '';
    const gaps = counts.unassessed ? ' · ' + number(counts.unassessed) + ' unassessed' : '';
    return 'Requirements on ' + number(covered) + ' of ' + countOf(total, 'device') + unchecked + gaps + '.';
  }

  function priority(row) {
    if (comparisonSide !== 'before') {
      if (filters['newly-failing'](row)) return 0;
      if (filters['no-longer-covered'](row)) return 1;
      if (row.before !== row.after && row.after === 'unassessed') return 2;
      if (filters.resolved(row)) return 3;
      if (row.before !== row.after || row.settingBefore !== row.settingAfter) return 4;
    }
    const status = comparisonSide === 'before' ? row.before : row.after;
    return status === 'mismatched' ? 5 : status === 'unassessed' ? 6 : status === 'matched' ? 7 : 8;
  }

  function renderOverview(impact) {
    byId('overview').hidden = !!state.hierarchy && !showingDevice();
    const list = byId('overview-list');
    const settings = renderInspector();
    if (byId('overview').hidden) {
      list.replaceChildren();
      return;
    }
    const rows = impact.overview;
    const selected = rows.filter(row => row.source !== 'unchecked').length;
    const context = state.hierarchy ? 'Effective policy · ' + deviceName(currentGroup()) : 'Policy overview';
    setText('overview-title', context + ' · ' + number(selected) + ' of ' + countOf(rows.length, 'setting') + ' required');
    const group = currentGroup();
    const captures = state.hierarchy ? group.count ? '' : 'No eligible capture' : countOf(group.count, 'device');
    setText('overview-group', [group.label, captures, 'Draft requirements'].filter(Boolean).join(' · '));
    list.setAttribute('aria-label', state.hierarchy ? 'Requirements for the selected device' : 'Requirements for the selected group');
    const expanded = new Set();
    if (settings && list.dataset.path === group.group) {
      for (const trace of list.querySelectorAll('details[open]')) expanded.add(trace.dataset.dimension);
    }
    list.dataset.path = settings ? group.group : '';
    list.replaceChildren(...rows.map(row => {
      const active = state.target.dimension === row.dimension;
      const item = node('li', undefined, 'overview-line' + (active ? ' selected' : '') + (settings ? ' device-setting' : ''));
      const label = settingName(row.dimension);
      const title = button(label, () => {
        if (blocked()) return;
        if (preview?.error) return focusInput();
        byId('overview').open = false;
        byId('setting-picker').focus();
        if (state.hierarchy) {
          const scope = state.target.hierarchyScope;
          const selected = targetFor(currentGroup(), scope, row.dimension);
          if (selected.dimension !== row.dimension) {
            notice('This setting is unavailable at ' + scopeNames[scope] + ' scope. Select a more specific scope to edit it.');
            byId('hierarchy-' + scope).focus();
          } else switchTarget(selected);
        } else switchTarget({ ...state.target, dimension: row.dimension });
      });
      if (active) title.setAttribute('aria-current','true');
      const missing = row.source === 'unchecked';
      const status = missing ? 'unchecked' : row.mismatched ? 'mismatched' : row.unassessed || !row.matched ? 'unassessed' : 'matched';
      const [outcome, style] = statuses[status];
      const matched = state.hierarchy || missing || !row.total ? outcome : number(row.matched) + ' / ' + number(row.total) + ' match';
      const coverage = node('span', matched, style);
      const detail = node('div', undefined, 'detail small');
      if (missing) detail.append(node('span', 'No requirement', 'muted'));
      else {
        const setting = settings?.[row.dimension];
        const source = row.hierarchyScope ? scopeNames[row.hierarchyScope] : row.source === 'group' ? 'Group override' : state.version === 1 ? 'Platform' : 'Platform default';
        const prefix = setting?.enforced ? 'Enforced by ' : setting && setting.scope !== 'device' ? 'Inherited from ' : '';
        detail.append(node('span', prefix + source + ' · ', setting?.enforced ? 'inspector-source' : 'muted'),
          valueNode(row.values, 'Unchecked', 'Require absence'));
        if (setting?.other.length) detail.append(inspectorTrace(row, setting, expanded.has(row.dimension)));
      }
      item.append(title, coverage, detail);
      if (!state.hierarchy && (row.unassessed || row.mismatched)) {
        const issues = [row.mismatched && number(row.mismatched) + ' differ', row.unassessed && number(row.unassessed) + ' unassessed'];
        item.append(node('p', issues.filter(Boolean).join(' · '), 'detail small warning'));
      }
      return item;
    }));
  }
  function renderResults(impact) {
    renderOverview(impact);
    const dimension = state.target.dimension;
    setText('setting-column', settingName(dimension));
    byId('setting-scope').setAttribute('aria-pressed', String(selectedOnly));
    byId('policy-scope').setAttribute('aria-pressed', String(!selectedOnly));
    const prefix = comparisonSide === 'before' ? 'Before the draft. ' : '';
    setText('result-context', prefix + (selectedOnly ? 'Showing only ' + settingName(dimension) + ' on supported platforms.' :
      'Each device counts once. Unassessed takes priority over a mismatch. Open Selected setting to isolate ' + settingName(dimension) + '.'));
    byId('count-body').replaceChildren(...Object.entries(countLabels).map(([key, label]) => {
      const tr = node('tr');
      const th = node('th', label);
      th.scope = 'row';
      tr.append(th);
      const filter = key === 'untargeted' ? 'unchecked' : key;
      for (const setting of [true, false]) {
        const cell = node('td');
        for (const side of ['before','after']) {
          if (side === 'after') cell.append(' → ');
          const counts = setting ? (side === 'before' ? impact.settingBefore : impact.settingAfter) : impact[side];
          const show = button(number(counts[key]), () => inspect(setting,filter,side));
          const desc = (setting ? settingName(dimension) : 'Whole policy') + ' · ' + label + ' · ' +
            (side === 'before' ? 'Before' : 'Draft') + ' · ' + countOf(counts[key], 'device');
          show.setAttribute('aria-label', desc);
          show.title = desc;
          show.setAttribute('aria-pressed', String(selectedOnly === setting && comparisonSide === side && resultFilter.value === filter));
          cell.append(show);
        }
        tr.append(cell);
      }
      return tr;
    }));
    const relevant = visibleRows(impact);
    byId('delta').replaceChildren(...[['resolved','resolved'],['newly-failing','newly failing'],['no-longer-covered','no longer covered']]
      .map(([key, title]) => button(number(relevant.filter(filters[key]).length) + ' ' + title, () => inspect(selectedOnly,key))));
    const vty = byId('vty-alert');
    vty.replaceChildren();
    vty.hidden = dimension !== 'managementAcl';
    for (const kind of ['missing','undefined']) {
      const value = 'vty-' + kind;
      const option = resultFilter.querySelector('option[value="' + value + '"]');
      option.hidden = vty.hidden;
      if (vty.hidden) continue;
      vty.append(button(option.textContent + ' · ' + number(impact.rows.filter(filters[value]).length), () => inspect(true,value)));
    }
    if (!vty.hidden) vty.append(node('p', 'Bindings determine the policy match. Missing ranges and undefined ACLs are separate findings.', 'muted'));
  }
`;
