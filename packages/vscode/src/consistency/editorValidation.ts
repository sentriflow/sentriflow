// Policy checks cover the whole draft, including settings outside the active group.
export const validationCss = `
  #validation, #review-validation { margin-top: 10px; }
  .checks summary { padding: 8px 10px; font-weight: 600; }
  .checks li { padding: 7px 10px; border-top: 1px solid var(--border); }
  .checks p { margin: 0; }
  .checks button { padding: 2px 0; min-height: 22px; text-align: left; }
  .checks .help { padding: 0 10px 7px; }
  .checks .issues { max-height: 13rem; overflow: auto; }
`;

export const validationScript = String.raw`
  function hasErrors(impact) {
    return impact?.diagnostics?.some(issue => issue.severity === 'error');
  }

  function editIssue(target) {
    if (blocked()) return;
    if (preview?.error) return focusInput();
    if (dialog.open) {
      // The dialog normally returns focus to Review. Wait for its close handler.
      dialog.addEventListener('close', () => editIssue(target), { once: true });
      dialog.close();
      return;
    }
    if (target.hierarchyScope && (waitingFor || !sameTarget(target, state.target))) {
      const member = state.groups.find(entry => entry.vendor === target.vendor && entry.group === target.group);
      if (member) selectMember(member, target.hierarchyScope, false, target.dimension);
      return;
    }
    if (sameTarget(target, state.target)) {
      if (input.mode === 'exact') focusInput();
      else byId('mode').focus();
      return;
    }
    byId('setting-picker').focus();
    switchTarget(target);
  }

  function issueRow(issue) {
    const { vendor, group, dimension, message, severity } = issue;
    const item = node('li');
    if (state.version === 3) {
      const scope = issue.hierarchyScope;
      const where = [scope && scopeNames[scope], vendor && vendorName(vendor), issue.site, issue.role, group, dimension && settingName(dimension)].filter(Boolean);
      item.append(node('strong', [severity === 'error' ? 'Error' : 'Warning', ...where].join(' · '),
        severity === 'error' ? 'error' : 'warning'), node('p', message));
      const matches = entry => (!vendor || entry.vendor === vendor) && (group === undefined || entry.group === group) &&
        (!issue.site || entry.site === issue.site) && (!issue.role || entry.role === issue.role);
      const candidate = matches(currentGroup()) ? currentGroup() : state.groups.find(matches);
      if (candidate && dimension && labels.capabilities[candidate.vendor]?.includes(dimension)) {
        const text = scope ? 'Review ' + scopeNames[scope] + ' requirement' : 'Review device setting';
        const target = targetFor(candidate, scope || 'device', dimension);
        if (target.dimension !== dimension) return item;
        const link = button(text, () => editIssue(target));
        link.setAttribute('aria-label', [text, ...where].join(' · '));
        item.append(link);
      }
      return item;
    }
    const groupScope = state.version === 2 && group !== undefined && !issue.inherited;
    const scope = state.version !== 2 ? undefined : groupScope ? group : group ? group + ' · Inherited' : vendor ? 'Platform default' : undefined;
    const where = [vendor && vendorName(vendor), scope, dimension && settingName(dimension)].filter(Boolean);
    const title = [severity === 'error' ? 'Error' : 'Warning', ...where].join(' · ');
    item.append(node('strong', title, severity === 'error' ? 'error' : 'warning'), node('p', message));
    const match = group !== undefined && state.version === 2
      ? state.groups.find(entry => entry.vendor === vendor && entry.group === group)
      : state.target.vendor === vendor ? currentGroup() : state.groups.find(entry => entry.vendor === vendor);
    if (match && labels.capabilities[vendor]?.includes(dimension)) {
      const target = { vendor, group: match.group, dimension, scope: groupScope ? 'group' : 'platform' };
      const text = groupScope ? 'Review group override' : state.version === 1 ? 'Review setting' : 'Review platform default';
      const link = button(text, () => editIssue(target));
      link.setAttribute('aria-label', [text, ...where].join(' · '));
      item.append(link);
    } else if (severity === 'error' && groupScope && !match) {
      item.append(node('p', 'This group has no eligible captures. Undo the conflicting change or include the group in a new review.', 'small'));
    }
    return item;
  }

  let shownImpact;
  let showingStaged;
  function renderValidation(impact, reviewing = false) {
    const stagedOnly = !reviewing && Boolean(preview?.error || awaitingPreview);
    if (!reviewing) {
      // Filtering devices does not change validation. Keep the current page, scroll and focus.
      if (impact === shownImpact && showingStaged === stagedOnly) return;
      shownImpact = impact;
      showingStaged = stagedOnly;
    }
    const root = byId(reviewing ? 'review-validation' : 'validation');
    const issues = impact.diagnostics || [];
    const errors = issues.filter(item => item.severity === 'error');
    const warnings = issues.filter(item => item.severity === 'warning');
    const previous = root.querySelector('details');
    root.hidden = !issues.length && !reviewing;
    if (!issues.length) {
      root.replaceChildren(node('p', 'No policy errors or warnings.', 'muted small'));
      return;
    }
    const details = node('details', undefined, 'panel checks');
    const counts = [errors.length && countOf(errors.length, 'error'), warnings.length && countOf(warnings.length, 'warning')].filter(Boolean);
    const title = stagedOnly ? 'Staged policy checks' : 'Policy checks';
    const summary = node('summary', title + ' · ' + counts.join(' · '), errors.length ? 'error' : 'warning');
    const help = errors.length
      ? 'Resolve errors before applying or saving. Fleet counts are a preview only.'
      : 'Warnings do not block saving. One device can trigger several warnings. Fleet impact counts each device once.';
    const categories = new Map();
    const names = { 'fully-overridden': 'Fully overridden requirements', unassessed: 'Unassessed requirements', 'vty-gap': 'VTY coverage gaps',
      'vty-undefined': 'Undefined VTY ACLs', 'redundant-override': 'Redundant overrides', 'no-target-group': 'Missing captures' };
    for (const warning of warnings) {
      const label = names[warning.code] || 'Other warnings';
      categories.set(label, (categories.get(label) || 0) + 1);
    }
    const list = node('ul', undefined, 'issues');
    list.setAttribute('aria-live', 'off');
    const ordered = errors.concat(warnings.filter(issue => issue.code === 'fully-overridden'),
      warnings.filter(issue => issue.code !== 'fully-overridden'));
    let limit = 0;
    const more = button('Show more policy checks', () => renderList(true));
    function renderList(focus) {
      const start = limit;
      limit = Math.min(start + 20, ordered.length);
      for (const issue of ordered.slice(start, limit)) list.append(issueRow(issue));
      more.hidden = limit >= ordered.length;
      if (focus) {
        const row = list.children[start];
        row.tabIndex = -1;
        row.focus();
      }
    }
    details.open = reviewing || (errors.length > 0 && !previous?.querySelector('.error')) || !!previous?.open;
    details.append(summary, node('p', help, 'small help'));
    if (categories.size) details.append(node('p', [...categories].map(([name, count]) => name + ' (' + number(count) + ')').join(' · '), 'small help'));
    details.append(list, more);
    if (details.open) renderList();
    details.addEventListener('toggle', () => { if (details.open && !limit) renderList(); });
    root.replaceChildren(details);
  }
`;
