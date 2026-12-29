export function consistencyHtml(nonce: string): string {
  const safeNonce = nonce.replace(/[^a-zA-Z0-9+/_=-]/g, '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Configuration Consistency</title>
<style nonce="${safeNonce}">
  :root { color-scheme: light dark; --bg: var(--vscode-editor-background); --fg: var(--vscode-editor-foreground); --muted: var(--vscode-descriptionForeground); --border: var(--vscode-panel-border, var(--vscode-widget-border, #7776)); --link: var(--vscode-textLink-foreground); --surface: var(--vscode-sideBar-background, var(--bg)); --hover: var(--vscode-list-hoverBackground); --focus: var(--vscode-focusBorder); --warning: var(--vscode-editorWarning-foreground, #b98537); --good: var(--vscode-charts-green, #4c9c78); }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px clamp(18px, 4vw, 56px) 56px; background: var(--bg); color: var(--fg); font-family: var(--vscode-font-family, system-ui); font-size: 13px; line-height: 1.5; }
  main { max-width: 1180px; margin: auto; }
  h1, h2, h3, p { margin: 0; }
  h1 { font-size: 30px; line-height: 1.18; letter-spacing: -.025em; font-weight: 650; }
  h2 { font-size: 19px; line-height: 1.3; font-weight: 650; }
  h3 { font-size: 14px; font-weight: 650; }
  button, input, select { font: inherit; color: inherit; }
  button, summary { cursor: pointer; }
  button { border: 1px solid var(--border); background: var(--surface); border-radius: 5px; padding: 6px 11px; }
  button:hover { background: var(--hover); }
  button:disabled { opacity: .55; cursor: default; }
  .primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border-color: transparent; }
  .primary:hover:not(:disabled) { background: var(--vscode-button-hoverBackground); }
  :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  .heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
  .heading > div { min-width: 0; }
  .kicker { font-size: 11px; font-weight: 700; letter-spacing: .09em; text-transform: uppercase; color: var(--link); margin-bottom: 7px; }
  .subtle { color: var(--muted); }
  .actions, .tokens, .status-line, .filter, .row-actions { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
  .actions button { display: inline-flex; align-items: center; gap: 6px; }
  .actions svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linejoin: round; stroke-linecap: round; flex-shrink: 0; }
  .intro { margin-top: 8px; }
  .scope, .policy-binding { overflow-wrap: anywhere; }
  .platform-bar { display: flex; align-items: center; flex-wrap: wrap; gap: 7px 14px; margin-top: 14px; }
  .policy-binding { display: flex; align-items: center; flex-wrap: wrap; gap: 7px 14px; margin-top: 16px; padding: 9px 12px; border: 1px solid var(--border); border-radius: 6px; }
  .policy-binding > div { flex: 1 1 240px; min-width: 0; }
  .facts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1px; margin: 24px 0; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; background: var(--border); }
  .fact { background: var(--surface); padding: 12px 15px; min-width: 0; }
  .fact p:first-child { font-size: 21px; font-weight: 650; line-height: 1.2; font-variant-numeric: tabular-nums; margin-bottom: 2px; }
  .fact p:last-child { font-size: 12px; color: var(--muted); }
  .table-wrap { margin-top: 8px; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; }
  table { width: 100%; table-layout: fixed; border-collapse: collapse; font-variant-numeric: tabular-nums; }
  th, td { padding: 8px 13px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; overflow-wrap: anywhere; }
  thead th { color: var(--muted); font-size: 11px; font-weight: 600; background: var(--surface); }
  tbody tr:last-child > * { border-bottom: 0; }
  .selected-row { background: var(--hover); }
  .selected-row th { box-shadow: inset 3px 0 var(--link); }
  .text-button { background: transparent; border-color: transparent; color: var(--link); padding: 2px 3px; text-align: left; }
  th .text-button { font-weight: 650; max-width: 100%; overflow-wrap: anywhere; }
  .setting-column { width: 18%; }
  .status-column { width: 22%; }
  .majority-column, .policy-column { width: 30%; }
  .agreement .tokens, .policy-column .tokens { margin-top: 7px; }
  .narrow-label { display: none; }
  progress { display: block; width: 100%; height: 5px; margin-top: 3px; appearance: none; border: 0; background: var(--border); border-radius: 9px; overflow: hidden; }
  progress::-webkit-progress-bar { background: var(--border); }
  progress::-webkit-progress-value { background: var(--link); }
  .badge { display: inline-block; border: 1px solid var(--border); border-radius: 4px; font-size: 11px; padding: 1px 6px; line-height: 1.55; }
  .warning { color: var(--warning); }
  .good { color: var(--good); }
  .tabs { display: flex; flex-wrap: wrap; gap: 4px; margin: 24px 0 16px; border-bottom: 1px solid var(--border); }
  .tabs button { background: transparent; border: 0; border-radius: 0; border-bottom: 2px solid transparent; padding: 8px 11px; }
  .tabs button:hover { background: var(--hover); }
  .tabs button[aria-pressed=true] { border-bottom-color: var(--link); font-weight: 650; }
  .detail-heading { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
  .detail-heading p { margin-top: 3px; }
  .highlight { border: 1px solid var(--border); border-radius: 6px; padding: 10px 13px; margin-top: 8px; display: grid; grid-template-columns: minmax(130px, .45fr) minmax(0, 1fr); gap: 8px; align-items: start; }
  .highlight .subtle { font-size: 12px; }
  .tokens { align-items: baseline; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
  code { font: 12px var(--vscode-editor-font-family, monospace); color: var(--vscode-textPreformat-foreground, var(--fg)); border: 1px solid var(--border); border-radius: 4px; background: var(--surface); padding: 2px 5px; min-width: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
  .filter { margin: 16px 0 13px; }
  input, select { background: var(--vscode-input-background, var(--surface)); color: var(--vscode-input-foreground, var(--fg)); border: 1px solid var(--vscode-input-border, var(--border)); border-radius: 5px; padding: 6px 8px; min-width: 0; }
  input { flex: 1; }
  input::placeholder { color: var(--vscode-input-placeholderForeground, var(--muted)); }
  .columns { display: grid; grid-template-columns: minmax(0, 1fr) minmax(175px, .36fr); gap: 14px; align-items: start; }
  .card { min-width: 0; border: 1px solid var(--border); border-radius: 6px; margin-top: 7px; }
  .variant-head { padding: 10px 11px 0; display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 7px 12px; }
  .variant-head > div:first-child { min-width: 0; flex: 1 1 125px; }
  .variant-head .status-line { margin-top: 6px; }
  .variant-head button { font-size: 12px; }
  summary { padding: 8px 11px; color: var(--link); }
  summary:hover { background: var(--hover); }
  .device-list { padding: 0; margin: 0; list-style: none; }
  .device-list > li, .frequency { border-top: 1px solid var(--border); padding: 7px 10px; overflow-wrap: anywhere; }
  .device-list p { margin-left: 3px; }
  .device-list button { max-width: 100%; overflow-wrap: anywhere; }
  .issue-list { padding: 0; margin: 3px 0 0 3px; list-style: none; }
  .issue-list li { padding: 6px 0; }
  .issue-list p { margin: 2px 0 0; }
  .vty-evidence + .variants { margin-top: 14px; }
  .source-line { font-size: 12px; }
  .more { margin: 8px 10px; }
  aside.card { margin: 0; background: var(--surface); }
  .aside-head { padding: 10px; }
  .frequency { display: flex; justify-content: space-between; align-items: baseline; gap: 5px; font-variant-numeric: tabular-nums; }
  .empty { border: 1px solid var(--border); padding: 12px; border-radius: 6px; color: var(--muted); margin-top: 7px; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  dialog { width: min(620px, calc(100% - 32px)); max-height: calc(100% - 40px); overflow: auto; border: 1px solid var(--border); border-radius: 8px; padding: 20px; background: var(--bg); color: var(--fg); box-shadow: 0 12px 40px #0006; }
  dialog::backdrop { background: #0008; }
  fieldset { border: 1px solid var(--border); border-radius: 6px; margin: 16px 0; padding: 8px 12px 10px; }
  fieldset label { display: block; }
  fieldset label + label { margin-top: 4px; }
  .preview-setting { display: grid; grid-template-columns: minmax(110px, .45fr) minmax(0, 1fr) auto; gap: 8px; align-items: start; border-bottom: 1px solid var(--border); padding: 8px 0; }
  .dialog-actions { justify-content: flex-end; margin-top: 16px; }
  [hidden] { display: none !important; }
  @media (max-width: 690px) { .columns { grid-template-columns: minmax(0, 1fr); } .facts { grid-template-columns: repeat(2, 1fr); } th, td { padding: 7px 6px; } }
  @media (max-width: 570px) {
    table, tbody { display: block; }
    thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
    tbody tr { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 12px; padding: 9px 12px; }
    tbody tr + tr { border-top: 1px solid var(--border); }
    tbody tr > * { display: block; width: auto; border-bottom: 0; padding: 0; }
    .selected-row { box-shadow: inset 3px 0 var(--link); }
    .selected-row th { box-shadow: none; }
    .agreement, tbody .policy-column { grid-column: span 2; }
    .narrow-label { display: block; color: var(--muted); font-size: 11px; }
    .highlight, .preview-setting { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 450px) { h1 { font-size: 24px; } }
</style>
</head>
<body>
<main>
  <header class="heading">
    <div>
      <p class="kicker">SentriFlow</p>
      <h1>Configuration consistency</h1>
      <p class="intro scope" id="scope">Loading review scope…</p>
    </div>
    <div class="actions">
      <button id="refresh" type="button" disabled>Refresh captures</button>
      <button id="import" type="button" title="Apply expected settings from a JSON file" disabled>Import policy…</button>
      <button id="export" type="button" disabled>
        <svg aria-hidden="true" viewBox="0 0 16 16"><path d="M6 2H5Q3.5 2 3.5 4V6Q3.5 8 1.5 8Q3.5 8 3.5 10V12Q3.5 14 5 14H6M10 2H11Q12.5 2 12.5 4V6Q12.5 8 14.5 8Q12.5 8 12.5 10V12Q12.5 14 11 14H10"/></svg>
        Export policy (JSON)…
      </button>
      <button class="primary" id="export-report" type="button" title="Export security findings, configuration consistency or both as HTML or Excel" disabled>
        <svg aria-hidden="true" viewBox="0 0 16 16"><path d="M1.5 2V14H15M5 11V7M9 11V3M13 11V5"/></svg>
        Export report…
      </button>
    </div>
  </header>
  <p class="intro subtle" id="loading" role="status">Loading peer groups…</p>
  <div id="content" hidden>
    <p class="intro subtle scope" id="snapshot-info"></p>
    <div class="platform-bar">
      <p id="platform-count" class="subtle" role="status"></p>
      <div id="platform-picker" hidden>
        <label class="sr-only" for="platform">Platform group</label>
        <select id="platform"></select>
      </div>
      <p id="peer-group" hidden></p>
    </div>
    <p class="intro" id="local-only" hidden>Open a trusted local workspace to import policies or save files.</p>
    <div id="attached-policy" class="policy-binding" hidden>
      <div aria-live="polite">
        <p>Attached policy · <strong id="policy-name"></strong></p>
        <p id="policy-scope" class="subtle"></p>
      </div>
      <button id="detach" type="button">Detach policy</button>
    </div>
    <div class="facts" id="facts" aria-label="Capture counts"></div>
    <section id="overview" aria-labelledby="overview-title" hidden>
      <h2 id="overview-title">Setting agreement</h2>
      <div class="table-wrap">
        <table aria-labelledby="overview-title" role="table">
          <thead role="rowgroup"><tr role="row">
            <th scope="col" role="columnheader" class="setting-column">Setting</th>
            <th scope="col" role="columnheader" class="status-column">Peer status</th>
            <th scope="col" role="columnheader" class="majority-column">Observed majority</th>
            <th scope="col" role="columnheader" class="policy-column">Expected matches</th>
          </tr></thead>
          <tbody id="checks" role="rowgroup"></tbody>
        </table>
      </div>
    </section>
    <nav class="tabs" aria-label="Report views">
      <button id="details-tab" type="button" aria-controls="details" aria-pressed="true">Setting details</button>
      <button id="excluded-tab" type="button" aria-controls="exclusions" aria-pressed="false">Excluded captures</button>
    </nav>
    <section id="details" aria-label="Setting details">
      <div id="detail-heading"></div>
      <div class="filter" id="detail-filters">
        <label class="sr-only" for="query">Find a device or reason</label>
        <input type="search" id="query" placeholder="Find a device or reason">
        <label class="sr-only" for="status">Device status</label>
        <select id="status">
          <option value="all">All statuses</option><option value="majority">Majority</option>
          <option value="outlier">Outliers</option><option value="unassessed">Unassessed</option>
          <option value="expected">Matches expected</option><option value="different">Differs from expected</option>
          <optgroup label="VTY evidence" id="vty-status-options" hidden>
            <option value="missing">Missing inbound ACL</option><option value="undefined">Undefined ACL</option>
          </optgroup>
        </select>
      </div>
      <div id="detail-results"></div>
    </section>
    <section id="exclusions" aria-labelledby="excluded-title" hidden>
      <h2 id="excluded-title">Excluded captures</h2>
      <p class="intro subtle">These captures were excluded from every setting comparison.</p>
      <div class="filter" id="excluded-filter">
        <label class="sr-only" for="excluded-query">Find an excluded device or reason</label>
        <input type="search" id="excluded-query" placeholder="Find an excluded device or reason">
      </div>
      <div id="excluded-results"></div>
    </section>
  </div>
</main>
<dialog id="export-dialog" aria-labelledby="export-title" aria-describedby="export-description">
  <h2 id="export-title">Export consistency policy</h2>
  <p id="export-description" class="intro subtle">Review the expected settings before saving a policy file.</p>
  <fieldset>
    <legend>Include expected settings from</legend>
    <label><input type="radio" name="export-mode" id="selected-mode" value="selected" checked> Current expected settings only</label>
    <label><input type="radio" name="export-mode" id="merged-mode" value="merged"> Fill settings without an expectation from this platform’s majorities</label>
  </fieldset>
  <div id="export-preview" aria-live="polite"></div>
  <div class="actions dialog-actions">
    <button id="cancel-export" type="button">Cancel</button>
    <button class="primary" id="confirm-export" type="button" disabled>Save as…</button>
  </div>
</dialog>
<script nonce="${safeNonce}">
  const vscode = acquireVsCodeApi();
  const byId = (id) => document.getElementById(id);
  const node = (tag, value, klass) => {
    const element = document.createElement(tag);
    if (value !== undefined) element.textContent = value;
    if (klass) element.className = klass;
    return element;
  };
  const button = (label, callback, klass) => {
    const element = node('button', label, klass);
    element.type = 'button';
    element.addEventListener('click', callback);
    return element;
  };
  const plural = (count, singular, pluralForm = singular + 's') =>
    count.toLocaleString() + ' ' + (count === 1 ? singular : pluralForm);
  const ratio = (count, total) => count.toLocaleString() + ' / ' + total.toLocaleString();
  const same = (left, right) =>
    left !== undefined && right !== undefined && left.length === right.length &&
    left.every((value, index) => value === right[index]);
  const filterMatches = (device, query) =>
    !query || device.deviceId.toLowerCase().includes(query) || (device.reason || '').toLowerCase().includes(query);
  const displayStatus = {
    consistent: ['Consistent', 'good'],
    'no-majority': ['No majority', 'warning'],
    insufficient: ['Too few peers', ''],
  };
  const vtyIssueLabels = { missing: 'Missing inbound ACL', undefined: 'Undefined ACL' };
  const isVtyIssue = (status) => Object.hasOwn(vtyIssueLabels, status);
  const vtyIssueDeviceCount = (check, kind) => new Set((check.vtyIssues || [])
    .filter((issue) => issue.kind === kind).map((issue) => issue.deviceId)).size;
  function vtyIssueTitle(issue) {
    const range = 'VTY ' + issue.range;
    if (!issue.acl) return range;
    const family = issue.family && (issue.family === 'ipv6' ? 'IPv6' : 'IPv4');
    return range + ' · ' + [family, 'ACL', issue.acl].filter(Boolean).join(' ');
  }
  const absenceNames = {
    ntp: 'NTP server',
    dns: 'DNS server',
    syslog: 'syslog destination',
    aaa: 'AAA server',
    managementAcl: 'inbound VTY ACL',
  };
  let state;
  let active;
  let showingExcluded = false;
  const expanded = new Set();
  const pageSize = 30;
  const pages = new Map();

  function send(type, fields = {}) {
    if (state) vscode.postMessage({ type, revision: state.revision, expectationsRevision: state.expectationsRevision, ...fields });
  }

  function absenceLabel(dimension, expected) {
    const name = absenceNames[dimension];
    return expected ? 'Expect no ' + name : 'No ' + name + ' configured';
  }

  function valuesBlock(dimension, values, expected = false) {
    const list = node('div', undefined, 'tokens');
    if (!values.length) list.append(node('span', absenceLabel(dimension, expected), expected ? '' : 'subtle'));
    for (const value of values) list.append(node('code', value));
    return list;
  }

  function badge(label, tone = '') {
    return node('span', label, 'badge ' + tone);
  }

  function addFact(container, value, label) {
    const tile = node('div', undefined, 'fact');
    tile.append(node('p', value.toLocaleString()), node('p', label));
    container.append(tile);
  }

  function expectationSource(dimension) {
    return state.policy?.vendor === state.activeVendor && state.policy.dimensions.includes(dimension) ? 'Imported' : 'Engineer';
  }

  function activeGroup() {
    return state?.report.groups.find(group => group.vendor === state.activeVendor);
  }

  function renderPlatforms() {
    const { activeVendor, report, retainedVendors, vendors } = state;
    const options = [
      ...report.groups.map(group => ({ vendor: group.vendor, devices: group.devices })),
      ...retainedVendors.map(vendor => ({ vendor, devices: 0 })),
    ];
    const picker = byId('platform');
    const focused = document.activeElement === picker;
    picker.replaceChildren(...options.map(({ vendor, devices }) => {
      const option = node('option', vendors[vendor] + ' · ' +
        (devices ? plural(devices, 'device') : 'No eligible captures'));
      option.value = vendor;
      return option;
    }));
    picker.value = activeVendor || '';
    byId('platform-count').textContent = plural(report.groups.length, 'platform group');
    byId('platform-picker').hidden = options.length < 2;
    byId('peer-group').hidden = !activeVendor || options.length > 1;
    byId('peer-group').textContent = activeVendor ? vendors[activeVendor] : '';
    if (focused && options.length > 1) picker.focus();
  }

  function narrowLabel(text) {
    const label = node('span', text, 'narrow-label');
    label.setAttribute('aria-hidden', 'true');
    return label;
  }

  function selectDimension(dimension) {
    active = dimension;
    showingExcluded = false;
    render();
    const selected = byId('checks').querySelector('[aria-current="true"]');
    if (selected) selected.focus();
    byId('detail-heading').scrollIntoView({ block: 'nearest' });
  }

  function render() {
    const { report, expected, labels, skipped, scopeLabel, policy: attachment } = state;
    const group = activeGroup();
    const checks = group ? group.checks : [];
    if (!checks.some((check) => check.dimension === active)) {
      active = checks.find((check) => check.status === 'outliers' || check.status === 'no-majority' || check.vtyIssues?.length)?.dimension || checks[0]?.dimension;
    }
    byId('loading').hidden = true;
    byId('content').hidden = false;
    const inGroup = group?.devices || 0;
    byId('scope').textContent = 'Scope · ' + (scopeLabel || 'Explorer selection');
    byId('snapshot-info').textContent = state.generatedAt
      ? 'Saved files · ' + new Date(state.generatedAt).toLocaleString() + ' · ' + state.securityCoverage : '';
    renderPlatforms();
    byId('attached-policy').hidden = !attachment;
    byId('policy-name').textContent = attachment?.name || '';
    byId('policy-scope').textContent = attachment ? state.vendors[attachment.vendor] + ' · ' + attachment.scope +
      ' · ' + (attachment.modified ? 'Edited' : 'As imported') +
      (report.groups.some(group => group.vendor === attachment.vendor) ? '' : ' · No eligible captures') : '';
    byId('refresh').disabled = false;
    const local = state.policyFilesAvailable === true;
    const required = 'Open a trusted local workspace to import policies or save files.';
    byId('import').disabled = !local || !report.groups.length;
    byId('import').title = !local ? required : report.groups.length ? 'Apply expected settings to a matching platform' : 'Choose eligible captures first';
    byId('detach').disabled = state.canDetachPolicy === false;
    byId('export-report').disabled = !local;
    byId('export-report').title = local ? 'Export this review as HTML or Excel' : required;
    byId('export').disabled = !local || (!Object.keys(expected).length && !checks.some((check) => check.majority));
    byId('export').title = !local ? required : byId('export').disabled ? 'Choose an expected variant first' : 'Preview expected settings for JSON export';
    byId('local-only').hidden = local;
    const facts = byId('facts');
    facts.replaceChildren();
    addFact(facts, inGroup, 'Devices in this platform');
    addFact(facts, report.excluded.length, 'Excluded captures');
    addFact(facts, skipped, 'Skipped by filename');
    const withDifferences = checks.filter(check => state.policyMatches[check.dimension]?.mismatches).length;
    addFact(facts, Object.keys(expected).length, 'Expected settings' +
      (withDifferences ? ' · ' + withDifferences + ' with differences' : ''));
    byId('overview').hidden = checks.length === 0;
    byId('checks').replaceChildren();
    for (const check of checks) {
      const current = check.dimension === active && !showingExcluded;
      const row = node('tr', undefined, current ? 'selected-row' : '');
      row.setAttribute('role', 'row');
      const setting = node('th');
      setting.scope = 'row';
      setting.setAttribute('role', 'rowheader');
      const choice = button(labels[check.dimension], () => selectDimension(check.dimension), 'text-button');
      choice.setAttribute('aria-controls', 'details');
      if (current) choice.setAttribute('aria-current', 'true');
      setting.append(choice);
      const status = node('td');
      status.setAttribute('role', 'cell');
      const badges = node('div', undefined, 'status-line');
      if (check.status !== 'consistent' || !check.unassessed.length) {
        badges.append(check.status === 'outliers'
          ? badge(plural(check.outliers.length, 'outlier'), 'warning')
          : check.status === 'consistent' && check.vtyIssues?.length
            ? badge('Unanimous') : badge(...displayStatus[check.status]));
      }
      if (check.unassessed.length) badges.append(badge(check.unassessed.length + ' unassessed', 'warning'));
      for (const [kind, label] of Object.entries(vtyIssueLabels)) {
        const count = vtyIssueDeviceCount(check, kind);
        if (count) badges.append(badge(label + ' · ' + plural(count, 'device'), 'warning'));
      }
      status.append(narrowLabel('Peer status'), badges);
      const majority = node('td', undefined, 'agreement');
      majority.setAttribute('role', 'cell');
      majority.append(narrowLabel('Observed majority'));
      if (check.majority) {
        majority.append(node('span', ratio(check.majority.count, check.compared)));
        const bar = node('progress');
        bar.max = check.compared;
        bar.value = check.majority.count;
        bar.setAttribute('aria-label', labels[check.dimension] + ' majority agreement');
        majority.append(bar, valuesBlock(check.dimension, check.majority.values));
      } else {
        majority.append(node('span', plural(check.compared, 'comparable device'), 'subtle'));
      }
      const comparison = state.policyMatches[check.dimension];
      const expectedValues = expected[check.dimension];
      const policy = node('td', undefined, 'policy-column');
      policy.setAttribute('role', 'cell');
      policy.append(narrowLabel('Expected matches'));
      if (expectedValues === undefined) policy.append(node('span', 'No expectation', 'subtle'));
      else {
        const counts = node('div', undefined, 'status-line');
        counts.append(node('span', check.compared ? ratio(comparison.matches, check.compared) + ' match' : 'No comparable devices'));
        const differs = comparison.mismatches;
        if (differs) counts.append(badge(plural(differs, 'differs', 'differ') + ' from expected', 'warning'));
        policy.append(counts, valuesBlock(check.dimension, expectedValues, true));
      }
      row.append(setting, status, majority, policy);
      byId('checks').append(row);
    }
    byId('excluded-tab').textContent = 'Excluded captures (' + report.excluded.length.toLocaleString() + ')';
    byId('excluded-tab').setAttribute('aria-pressed', String(showingExcluded));
    byId('details-tab').setAttribute('aria-pressed', String(!showingExcluded));
    byId('details').hidden = showingExcluded;
    byId('exclusions').hidden = !showingExcluded;
    if (showingExcluded) renderExcluded();
    else renderDetail(checks.find((check) => check.dimension === active));
    if (byId('export-dialog').open) renderExportPreview();
  }

  function selectedCheck() {
    return activeGroup()?.checks.find((check) => check.dimension === active);
  }

  function panel(label, note, setting, source, action) {
    const wrapper = node('div', undefined, 'highlight');
    const title = node('div');
    const status = node('div', undefined, 'status-line');
    status.append(node('h3', label));
    if (source) status.append(badge(source));
    title.append(status, node('p', note, 'subtle'));
    const data = node('div', undefined, 'row-actions');
    data.append(setting);
    if (action) data.append(action);
    wrapper.append(title, data);
    return wrapper;
  }

  function expectationPanel(label, dimension, note) {
    const clear = button('Clear expectation', () => send('remove', { dimension }), 'text-button');
    clear.setAttribute('aria-label', 'Clear expectation for ' + state.labels[dimension]);
    return panel(label, note, valuesBlock(dimension, state.expected[dimension], true), expectationSource(dimension), clear);
  }

  function renderDetail(check) {
    const heading = byId('detail-heading');
    heading.replaceChildren();
    byId('detail-filters').hidden = !check;
    if (!check) {
      const vendor = state.activeVendor && state.vendors[state.activeVendor];
      heading.append(node('h2', vendor ? 'No eligible ' + vendor + ' captures' : 'No comparable peer group'));
      for (const dimension of state.dimensions) {
        if (state.expected[dimension] === undefined) continue;
        heading.append(expectationPanel(state.labels[dimension], dimension, 'No comparable devices'));
      }
      const guidance = [];
      if (vendor && state.report.groups.length) guidance.push('Choose another platform group to see its evidence.');
      if (state.report.excluded.length) guidance.push('Review Excluded captures for details about this selection.');
      if (state.skipped) guidance.push('Folder discovery skipped unrecognised filenames. Run Check Configuration Consistency and choose Select files… to include them directly.');
      if (!guidance.length) guidance.push('No captures found. Run Check Configuration Consistency and choose a different folder or select saved files.');
      byId('detail-results').replaceChildren(node('p', guidance.join(' '), 'empty'));
      return;
    }
    const title = node('div', undefined, 'detail-heading');
    const main = node('div');
    main.append(node('h2', state.labels[check.dimension]));
    main.append(node('p', plural(check.compared, 'comparable device') + ' · ' +
      plural(check.unassessed.length, 'unassessed device') + ' · ' +
      plural(check.variants.length, 'observed variant'), 'subtle'));
    if (check.dimension === 'managementAcl') {
      main.append(node('p', 'Peer comparisons and policy matching use only the exact set of inbound VTY ACL bindings configured on each device.', 'subtle'));
    }
    title.append(main);
    heading.append(title);
    if (check.majority) {
      heading.append(panel('Observed majority', ratio(check.majority.count, check.compared) + ' comparable devices',
        valuesBlock(check.dimension, check.majority.values)));
    } else {
      const note = check.status === 'insufficient'
        ? 'At least three comparable devices are needed to establish a majority.'
        : 'A majority requires more than half of comparable devices to share the same variant.';
      heading.append(node('p', note, 'subtle'));
    }
    const expected = state.expected[check.dimension];
    const comparison = state.policyMatches[check.dimension];
    if (expected === undefined) {
      heading.append(panel('Expected setting', 'No expectation', node('span', 'Choose an observed variant below.', 'subtle')));
    } else {
      const note = check.compared ? ratio(comparison.matches, check.compared) + ' comparable devices match' : 'No comparable devices';
      heading.append(expectationPanel('Expected setting', check.dimension, note));
    }
    const filter = byId('status');
    byId('vty-status-options').hidden = check.dimension !== 'managementAcl';
    for (const option of filter.options) {
      option.disabled = (isVtyIssue(option.value) && check.dimension !== 'managementAcl') ||
        ((option.value === 'expected' || option.value === 'different') && expected === undefined);
    }
    if (filter.selectedOptions[0]?.disabled) filter.value = 'all';
    renderDeviceResults(check);
  }

  function sourceLines(deviceId, source) {
    const lines = node('div', undefined, 'row-actions');
    for (const line of source) {
      const jump = button('Line ' + line, () => send('open', { deviceId, line }), 'text-button source-line');
      jump.setAttribute('aria-label', 'Open ' + deviceId + ' at line ' + line);
      lines.append(jump);
    }
    return lines;
  }

  function deviceList(container, devices, key, canOpen) {
    const list = node('ul', undefined, 'device-list');
    const limit = pages.get(key) || pageSize;
    for (const device of devices.slice(0, limit)) {
      const entry = node('li');
      if (canOpen) {
        entry.append(button(device.deviceId, () => send('open', { deviceId: device.deviceId }), 'text-button'));
      } else {
        entry.append(node('div', device.deviceId));
      }
      if (device.reason) entry.append(node('p', device.reason, 'subtle'));
      if (canOpen && device.lines?.length) {
        entry.append(sourceLines(device.deviceId, device.lines));
      }
      if (device.vtyIssues) {
        const issues = node('ul', undefined, 'issue-list');
        for (const issue of device.vtyIssues) {
          const item = node('li');
          item.append(node('code', vtyIssueTitle(issue)), node('p', issue.reason, 'subtle'));
          if (issue.lines.length) item.append(sourceLines(device.deviceId, issue.lines));
          issues.append(item);
        }
        entry.append(issues);
      }
      list.append(entry);
    }
    container.replaceChildren(list);
    if (devices.length > limit) {
      container.append(button('Show ' + plural(Math.min(pageSize, devices.length - limit), 'more device'), () => {
        pages.set(key, limit + pageSize);
        deviceList(container, devices, key, canOpen);
        const newlyVisible = container.querySelector('.device-list > li:nth-child(' + (limit + 1) + ')');
        if (newlyVisible) {
          newlyVisible.tabIndex = -1;
          newlyVisible.focus({ preventScroll: true });
        }
      }, 'more'));
    }
  }

  function expandable(devices, key, query, reveal) {
    const details = node('details');
    const summary = node('summary', 'View ' + plural(devices.length, query ? 'matching device' : 'device'));
    const body = node('div');
    details.append(summary, body);
    details.open = expanded.has(key) || reveal;
    if (details.open) deviceList(body, devices, key, true);
    details.addEventListener('toggle', () => {
      if (details.open) {
        expanded.add(key);
        deviceList(body, devices, key, true);
      } else {
        expanded.delete(key);
        body.replaceChildren();
      }
    });
    return details;
  }

  function variantCard(check, variant, index, devices, query, reveal, isMajority, isExpected) {
    const card = node('article', undefined, 'card');
    const header = node('div', undefined, 'variant-head');
    const setting = node('div');
    const badges = node('div', undefined, 'status-line');
    badges.append(node('span', plural(variant.devices.length, 'device'), 'subtle'));
    if (isMajority) badges.append(badge('Majority', 'good'));
    else if (check.majority) badges.append(badge('Outlier variant', 'warning'));
    if (isExpected) badges.append(badge('Matches expected'));
    setting.append(valuesBlock(check.dimension, variant.values), badges);
    header.append(setting);
    if (!isExpected) {
      const choose = button(variant.values.length ? 'Set as expected' : absenceLabel(check.dimension, true),
        () => send('choose', { dimension: check.dimension, variant: index }));
      if (variant.values.length) choose.setAttribute('aria-label', 'Set ' + variant.values.join(', ') + ' as expected');
      header.append(choose);
    }
    card.append(header, expandable(devices, check.dimension + ':' + JSON.stringify(variant.values), query, reveal));
    return card;
  }

  function frequencyPanel(check) {
    const aside = node('aside', undefined, 'card');
    const heading = node('div', undefined, 'aside-head');
    heading.append(node('h3', 'Individual value usage'),
      node('p', check.dimension === 'managementAcl' ? 'Comparable devices using each VTY binding' :
        'Comparable devices using each value', 'subtle'));
    aside.append(heading);
    if (!check.frequencies.length) {
      aside.append(node('p', 'No explicit values observed.', 'frequency subtle'));
    }
    const rows = node('div');
    function renderFrequencies(limit) {
      rows.replaceChildren();
      for (const usage of check.frequencies.slice(0, limit)) {
        const row = node('div', undefined, 'frequency');
        row.append(node('code', usage.value), node('span', ratio(usage.count, check.compared)));
        rows.append(row);
      }
      if (check.frequencies.length > limit) {
        rows.append(button('Show more values', () => renderFrequencies(limit + pageSize), 'more'));
      }
    }
    renderFrequencies(10);
    aside.append(rows);
    return aside;
  }

  function vtyEvidence(check, status, query) {
    if (!check.vtyIssues?.length) return;
    const evidence = node('section', undefined, 'vty-evidence');
    evidence.setAttribute('aria-label', 'VTY evidence');
    for (const [kind, label] of Object.entries(vtyIssueLabels)) {
      if (status !== 'all' && status !== kind) continue;
      const groups = new Map();
      for (const issue of check.vtyIssues) {
        if (issue.kind !== kind) continue;
        const searchable = [label, vtyIssueTitle(issue), issue.family, ...issue.lines.map((line) => 'line ' + line)];
        if (!filterMatches(issue, query) && !searchable.some((value) => value?.toLowerCase().includes(query))) continue;
        if (!groups.has(issue.deviceId)) groups.set(issue.deviceId, { deviceId: issue.deviceId, vtyIssues: [] });
        groups.get(issue.deviceId).vtyIssues.push(issue);
      }
      const devices = Array.from(groups.values());
      if (!devices.length) continue;
      const card = node('article', undefined, 'card');
      const header = node('div', undefined, 'variant-head');
      header.append(node('h3', label), badge(plural(vtyIssueDeviceCount(check, kind), 'device'), 'warning'));
      const reveal = status === kind || Boolean(query) && devices.length <= 10;
      card.append(header, expandable(devices, check.dimension + ':issue:' + kind, query, reveal));
      evidence.append(card);
    }
    if (evidence.firstChild) return evidence;
  }

  function renderDeviceResults(check) {
    const query = byId('query').value.toLowerCase().trim();
    const status = byId('status').value;
    const results = byId('detail-results');
    const evidence = vtyEvidence(check, status, query);
    if (isVtyIssue(status)) {
      results.replaceChildren(evidence || node('p', 'No devices match these filters.', 'empty'));
      return;
    }
    const comparison = state.policyMatches[check.dimension];
    const columns = node('div', undefined, 'columns');
    const settings = node('div');
    if (evidence) settings.append(evidence);
    const variants = node('div', undefined, 'variants');
    variants.append(node('h3', 'Observed variants'));
    const shown = [];
    if (status !== 'unassessed') {
      check.variants.forEach((variant, index) => {
        const isMajority = same(variant.values, check.majority?.values);
        const isExpected = comparison?.variantMatches[index];
        if (status === 'majority' && !isMajority) return;
        if (status === 'outlier' && (!check.majority || isMajority)) return;
        if (status === 'expected' && !isExpected) return;
        if (status === 'different' && isExpected !== false) return;
        const devices = query ? variant.devices.filter((device) => filterMatches(device, query)) : variant.devices;
        if (devices.length) shown.push({ variant, index, devices, isMajority, isExpected });
      });
    }
    const reveal = Boolean(query) && shown.reduce((sum, item) => sum + item.devices.length, 0) <= 10;
    const cards = node('div');
    const pageKey = 'variants:' + check.dimension + ':' + status;
    function renderVariants() {
      cards.replaceChildren();
      const limit = pages.get(pageKey) || pageSize;
      for (const row of shown.slice(0, limit)) {
        cards.append(variantCard(check, row.variant, row.index, row.devices, query, reveal, row.isMajority, row.isExpected));
      }
      if (shown.length > limit) {
        cards.append(button('Show more variants (' + (shown.length - limit).toLocaleString() + ' remaining)', () => {
          pages.set(pageKey, limit + pageSize);
          renderVariants();
          cards.children[limit]?.querySelector('button, summary')?.focus();
        }, 'more'));
      }
    }
    renderVariants();
    variants.append(cards);
    let unassessedCount = 0;
    if (status === 'all' || status === 'unassessed') {
      const unassessed = check.unassessed.filter((device) => filterMatches(device, query));
      unassessedCount = unassessed.length;
      if (unassessedCount) {
        const card = node('article', undefined, 'card');
        const header = node('div', undefined, 'variant-head');
        header.append(node('h3', 'Unassessed'), badge(plural(check.unassessed.length, 'device'), 'warning'));
        card.append(header, expandable(unassessed, check.dimension + ':unassessed', query, Boolean(query) && unassessedCount <= 10));
        variants.append(card);
      }
    }
    if (shown.length || unassessedCount) settings.append(variants);
    else if (!evidence) settings.append(node('p', 'No devices match these filters.', 'empty'));
    columns.append(settings, frequencyPanel(check));
    results.replaceChildren(columns);
  }

  function renderExcluded() {
    const query = byId('excluded-query').value.toLowerCase().trim();
    const excluded = state.report.excluded.filter((device) => filterMatches(device, query));
    byId('excluded-filter').hidden = state.report.excluded.length === 0;
    const results = byId('excluded-results');
    if (!excluded.length) {
      results.replaceChildren(node('p', state.report.excluded.length ? 'No excluded captures match your search.' : 'No captures were excluded.', 'empty'));
      return;
    }
    const card = node('div', undefined, 'card');
    deviceList(card, excluded, 'excluded', false);
    results.replaceChildren(card);
  }

  function renderActiveResults() {
    const check = selectedCheck();
    if (check) renderDeviceResults(check);
  }

  function exportMode() {
    return byId('merged-mode').checked ? 'merged' : 'selected';
  }

  function renderExportPreview() {
    const mode = exportMode();
    const { expected, dimensions, labels, activeVendor, vendors } = state;
    const checks = activeGroup()?.checks || [];
    byId('export-description').textContent = 'Review the expected settings for ' + vendors[activeVendor] + ' before saving a policy file.';
    const preview = byId('export-preview');
    preview.replaceChildren();
    const omitted = [];
    let count = 0;
    for (const dimension of dimensions) {
      const label = labels[dimension];
      const selectedValues = expected[dimension];
      const check = checks.find((item) => item.dimension === dimension);
      const values = selectedValues ?? (mode === 'merged' ? check?.majority?.values : undefined);
      if (values === undefined) {
        omitted.push(label);
        continue;
      }
      const row = node('div', undefined, 'preview-setting');
      const source = node('div');
      source.append(badge(selectedValues === undefined ? 'Majority' : expectationSource(dimension)));
      if (!check) source.append(node('p', 'No current captures', 'warning'));
      else if (check.unassessed.length) source.append(node('p', check.unassessed.length + ' unassessed', 'warning'));
      row.append(node('h3', label), valuesBlock(dimension, values, true), source);
      preview.append(row);
      count++;
    }
    if (!count) preview.append(node('p', 'This mode has no expected settings to export.', 'empty'));
    if (omitted.length) {
      const omissions = node('p', 'Omitted settings', 'intro');
      omissions.append(node('span', ' · ' + omitted.join(', '), 'subtle'));
      preview.append(omissions);
    }
    byId('confirm-export').disabled = count === 0;
  }

  byId('query').addEventListener('input', renderActiveResults);
  byId('status').addEventListener('change', renderActiveResults);
  byId('platform').addEventListener('change', event => {
    const vendor = event.target.value;
    // A cancelled refresh can discard the request. Keep the label paired with the displayed evidence.
    event.target.value = state.activeVendor;
    send('selectPlatform', { vendor });
  });
  byId('excluded-query').addEventListener('input', renderExcluded);
  byId('details-tab').addEventListener('click', () => { showingExcluded = false; render(); });
  byId('excluded-tab').addEventListener('click', () => { showingExcluded = true; render(); });
  byId('refresh').addEventListener('click', () => send('refresh'));
  byId('import').addEventListener('click', () => send('import'));
  byId('detach').addEventListener('click', () => send('detach'));
  function openExportPreview() {
    const dialog = byId('export-dialog');
    if (dialog.open || !state?.policyFilesAvailable || byId('export').disabled) return;
    byId('selected-mode').checked = true;
    renderExportPreview();
    dialog.showModal();
    byId('selected-mode').focus();
  }

  byId('export').addEventListener('click', openExportPreview);
  byId('export-report').addEventListener('click', () => send('exportReport', { expectationsRevision: state.expectationsRevision }));
  byId('selected-mode').addEventListener('change', renderExportPreview);
  byId('merged-mode').addEventListener('change', renderExportPreview);
  byId('cancel-export').addEventListener('click', () => byId('export-dialog').close());
  byId('confirm-export').addEventListener('click', () => {
    renderExportPreview();
    if (byId('confirm-export').disabled) return;
    const mode = exportMode();
    byId('export-dialog').close();
    send('export', { mode, expectationsRevision: state.expectationsRevision });
  });
  window.addEventListener('message', (event) => {
    const payload = event.data;
    if (!payload || payload.type !== 'report' || (state && (payload.revision < state.revision ||
      (payload.revision === state.revision && payload.expectationsRevision < state.expectationsRevision)))) return;
    const newReview = state && payload.scopeChanged && payload.revision !== state.revision;
    const platformChanged = state && payload.activeVendor !== state.activeVendor;
    const attachmentChanged = state && (state.policy?.name !== payload.policy?.name ||
      state.policy?.scope !== payload.policy?.scope || state.policy?.vendor !== payload.policy?.vendor);
    if (state && (!payload.policyFilesAvailable || payload.revision !== state.revision || payload.expectationsRevision !== state.expectationsRevision)) {
      byId('export-dialog').close();
    }
    if (newReview || platformChanged) {
      active = undefined;
      showingExcluded = false;
      expanded.clear();
      pages.clear();
      byId('query').value = '';
      byId('status').value = 'all';
      if (newReview) byId('excluded-query').value = '';
    }
    state = payload;
    render();
    if (newReview || attachmentChanged) window.scrollTo(0, 0);
    if (payload.preview) openExportPreview();
  });
  vscode.postMessage({ type: 'ready' });
</script>
</body>
</html>`;
}
