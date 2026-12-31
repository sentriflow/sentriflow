// Keep path bucketing independent of presentation. The extension host evaluates
// every pattern, so this view cannot disagree with a CLI scan about a match.
export const layoutPreviewModel = String.raw`
  const statuses = ['all', 'mapped', 'excluded', 'groups', 'unmatched', 'ambiguous', 'incomplete'];

  function indexPaths(rows) {
    const counts = Object.fromEntries(statuses.map(key => [key, 0]));
    const groups = new Map();
    for (const row of rows) {
      counts.all++;
      counts[row.status]++;
      if (row.status === 'mapped' && row.peerGroup) {
        groups.set(row.peerGroup, (groups.get(row.peerGroup) || 0) + 1);
      }
    }
    counts.groups = groups.size;
    return { rows, counts, groups };
  }

  function resultsFor(index, filter, peer, query) {
    const term = query.trim().toLowerCase();
    const matches = value => value?.toLowerCase().includes(term);
    if (filter === 'groups') {
      return [...index.groups].filter(([name]) => matches(name));
    }
    return index.rows.filter(row =>
      (filter === 'all' || filter === row.status) && (!peer || row.peerGroup === peer) &&
      (!term || [row.path, row.peerGroup, row.platform, ...Object.values(row.attributes)].some(matches)));
  }
`;

export const layoutPreviewScript = String.raw`
  let index = indexPaths([]), filter = 'all', peer, page = 0;
  const pageSize = 20;
  const labels = {
    all: 'All files', mapped: 'Mapped', excluded: 'Excluded', unmatched: 'Unmatched',
    ambiguous: 'Ambiguous', incomplete: 'Incomplete', groups: 'Group labels',
  };
  const hints = {
    excluded: 'Skipped before scanning. You can still open a file to lint it.',
    unmatched: 'No pattern matches. Use a file below to build another pattern.',
    ambiguous: 'More than one pattern matches. Use a fixed folder to distinguish the layouts.',
    incomplete: 'A selected grouping field is missing. Check the attributes on each file.',
    groups: 'Select a label to see its files. Scans split each label by detected platform.',
  };
  const number = n => n.toLocaleString();
  const query = id('query');
  const chips = new Map();

  for (const key of statuses) {
    const button = key === 'all' ? id('show-all') : el('button');
    button.id = 'show-' + key;
    if (key !== 'all') {
      button.append(el('strong'), el('span'));
      id('totals').append(button);
    }
    button.addEventListener('click', () => showFilter(key));
    chips.set(key, button);
  }

  function showProblem(message) {
    id('problem').textContent = message;
    id('problem').hidden = !message;
    for (const name of ['totals', 'hint', 'results', 'query', 'show-all', 'range', 'pages', 'group-head']) {
      id(name).hidden = !!message;
    }
  }

  function showFilter(key, name) {
    page = 0;
    peer = name;
    filter = key;
    query.value = '';
    showResults();
    if (peer) id('back').focus();
  }

  function showResults() {
    const { counts } = index;
    const grouping = layout.groupBy.length > 0;
    const pending = counts.unmatched + counts.ambiguous + counts.incomplete;
    for (const [key, button] of chips) {
      button.setAttribute('aria-pressed', String(key === filter && !peer));
      if (key === 'all') {
        button.textContent = 'All files (' + number(counts.all) + ')';
        continue;
      }
      button.firstChild.textContent = number(counts[key]);
      button.lastChild.textContent = labels[key];
      button.classList.toggle('issue', !!counts[key] && ['unmatched','ambiguous','incomplete'].includes(key));
      button.hidden = !layout.patterns.length && !pending && !['mapped','excluded','groups',filter].includes(key);
    }
    const results = resultsFor(index, filter, peer, query.value);
    const showGroups = filter === 'groups';
    query.placeholder = showGroups ? 'Find a peer group' : 'Find a path, field value or peer group';
    id('group-head').hidden = !peer;
    id('back').hidden = !peer;
    id('group-name').textContent = peer || '';
    id('hint').textContent = showGroups && !grouping ? 'Select grouping fields to preview peer groups.'
      : hints[filter] || (!counts.all ? 'No configuration files were found in this folder.'
      : counts.excluded === counts.all ? 'All files are excluded. Review the exclusions before saving.'
      : pending ? number(pending) + (pending === 1 ? ' file needs' : ' files need') +
        ' attention.' + (grouping ? ' These files cannot vote in peer groups.' : ' Review the highlighted counts.')
      : grouping ? 'Scans separate peers by detected platform, even within the same group.'
      : 'No peer grouping selected. Scans compare devices by platform.');
    id('hint').classList.toggle('warning', filter === 'all' && !!counts.all && (pending > 0 || counts.excluded === counts.all));
    const start = page * pageSize;
    const end = Math.min(start + pageSize, results.length);
    id('range').textContent = results.length ? number(start + 1) + '–' + number(end) + ' of ' + number(results.length)
      : query.value ? 'No matches' : 'No ' + (showGroups ? 'groups' : 'files') + ' in this view';
    id('previous').disabled = !page;
    id('next').disabled = end >= results.length;
    id('pages').hidden = results.length <= pageSize;

    const list = id('results');
    list.replaceChildren();
    list.scrollTop = 0;
    for (const item of results.slice(start, end)) {
      const li = el('li');
      if (showGroups) {
        const [name, n] = item;
        const button = el('button', name, 'link');
        button.addEventListener('click', () => showFilter('mapped', name));
        li.append(button, el('span', number(n) + (n === 1 ? ' file' : ' files'), 'muted'));
      } else {
        const { path, status, attributes, reason, pattern, platform, peerGroup } = item;
        const pathButton = el('button', path, 'link path');
        pathButton.title = 'Use this file as the mapping sample';
        pathButton.setAttribute('aria-label', 'Use sample ' + path);
        pathButton.addEventListener('click', () => useSample(path));
        const line = el('div', '', 'row');
        line.append(pathButton, el('span', labels[status], status === 'mapped' ? 'success' :
          status === 'excluded' ? 'muted' : 'warning'));
        li.append(line);
        if (reason) li.append(el('p', reason, 'muted'));
        if (peerGroup || platform) li.append(el('p', [platform, peerGroup].filter(Boolean).join(' · ')));
        if (pattern || Object.keys(attributes).length) {
          const details = el('details');
          details.append(el('summary', 'Mapping details'));
          if (pattern) details.append(el('code', pattern));
          for (const [field, value] of Object.entries(attributes)) {
            const entry = el('div', '', 'pair');
            entry.append(el('span', display(field), 'muted'), el('span', value));
            details.append(entry);
          }
          li.append(details);
        }
      }
      list.append(li);
    }
  }

  function updateResults(rows, hasPatterns) {
    labels.mapped = hasPatterns ? 'Mapped' : 'Included';
    index = indexPaths(rows);
    page = 0;
    if (peer && !index.groups.has(peer)) { peer = undefined; filter = 'groups'; }
    showResults();
  }

  id('back').addEventListener('click', () => {
    showFilter('groups');
    chips.get('groups').focus();
  });
  query.addEventListener('input', () => { page = 0; showResults(); });
  function turn(delta) {
    page += delta;
    showResults();
    id('range').focus();
  }
  id('previous').addEventListener('click', () => turn(-1));
  id('next').addEventListener('click', () => turn(1));
`;
