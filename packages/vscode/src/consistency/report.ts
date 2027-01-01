import { persistenceScript } from './policyStatusView';
import { editableSettings } from './editorTypes';
import { fleetCss, fleetHtml, fleetRowsScript, fleetScript } from './reportFleet';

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
  .platform-bar select { max-width: 100%; }
  .platform-bar > * { min-width: 0; max-width: 100%; }
  .platform-bar { display: flex; align-items: center; flex-wrap: wrap; gap: 7px 14px; margin-top: 14px; }
  .policy-binding { display: flex; align-items: center; flex-wrap: wrap; gap: 7px 14px; margin-top: 16px; padding: 9px 12px; border: 1px solid var(--border); border-radius: 6px; }
  .policy-binding > div { flex: 1 1 240px; min-width: 0; }
  .facts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1px; margin: 24px 0; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; background: var(--border); }
  .fact { background: var(--surface); padding: 12px 15px; min-width: 0; }
  .fact p:first-child { font-size: 21px; font-weight: 650; line-height: 1.2; font-variant-numeric: tabular-nums; margin-bottom: 2px; }
  .fact p:last-child { font-size: 12px; color: var(--muted); }
  .overview-heading, .overview-controls, .notice-mode { display: flex; align-items: center; flex-wrap: wrap; gap: 7px 12px; }
  .overview-heading { justify-content: space-between; }
  .overview-controls label, .notice-mode label { font-weight: 600; }
  .overview-note { margin-top: 7px; }
  .notice-mode { margin: 10px 0; }
  .notice-mode p { flex-basis: 100%; }
  .notice-info { min-width: 0; max-width: 100%; }
  .notice-info summary { font-size: 12px; padding: 2px 0; }
  .notice-info code { display: block; max-width: 100%; }
  .notice-name { font-weight: 600; overflow-wrap: anywhere; }
  .notice-info[open] { flex-basis: 100%; }
  .notice-mode select, .notice-reference select { max-width: 100%; }
  .notice-reference { margin-top: 8px; }
  .notice-card .variant-head { display: grid; grid-template-columns: minmax(0, 1fr); }
  .notice-card .variant-head > div:first-child { display: flex; flex-wrap: wrap; align-items: baseline; gap: 3px 12px; }
  .notice-card .variant-head .status-line { margin: 0; }
  .notice-card .source-line { flex-basis: 100%; overflow-wrap: anywhere; }
  .frequency > span:last-child { white-space: nowrap; }
  .variant-head .row-actions { min-width: 0; max-width: 100%; }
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
  #groups-dialog { width: min(720px, calc(100% - 32px)); }
  #export-dialog { width: min(780px, calc(100% - 32px)); }
  .group-controls { margin-top: 15px; }
  .group-controls label, .pattern-row label { font-weight: 600; }
  .group-controls select { max-width: 100%; }
  .group-summary { margin-top: 12px; align-items: flex-start; max-height: 112px; overflow: auto; }
  .group-summary .badge { max-width: 100%; overflow-wrap: anywhere; }
  .membership { max-height: 260px; overflow: auto; padding: 0; margin: 7px 0 0; list-style: none; border: 1px solid var(--border); border-radius: 6px; }
  .membership li { padding: 7px 10px; overflow-wrap: anywhere; }
  .membership li + li { border-top: 1px solid var(--border); }
  .pattern-row { display: flex; gap: 8px; align-items: end; flex-wrap: wrap; margin: 7px 0; }
  .pattern-row label { min-width: 120px; flex: 1; display: grid; gap: 3px; }
  .preview-setting h3, .preview-setting p { overflow-wrap: anywhere; }
  dialog::backdrop { background: #0008; }
  fieldset { border: 1px solid var(--border); border-radius: 6px; margin: 16px 0; padding: 8px 12px 10px; }
  fieldset label { display: block; }
  fieldset label + label { margin-top: 4px; }
  .preview-setting { display: grid; grid-template-columns: minmax(110px, .45fr) minmax(0, 1fr) auto; gap: 8px; align-items: start; border-bottom: 1px solid var(--border); padding: 8px 0; }
  .preview-setting:last-child { border-bottom: 0; }
  .preview-settings { padding: 0 11px; }
  #group-comparison > summary { padding: 4px 0; font-weight: 650; }
  .comparison-table { display: table; margin-top: 6px; }
  .comparison-table thead { position: static; width: auto; height: auto; overflow: visible; clip-path: none; white-space: normal; }
  .comparison-table tbody { display: table-row-group; }
  .comparison-table tr { display: table-row; }
  .comparison-table tr > * { display: table-cell; padding: 4px 6px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  .comparison-table tbody th { font-weight: 600; }
  .comparison-table tbody tr:last-child > * { border-bottom: 0; }
  .comparison-table tr[aria-current=true] { background: var(--surface); }
  .comparison-table tr[aria-current=true] th { box-shadow: inset 3px 0 var(--link); }
  .comparison-table .text-button { padding: 0; }
  .comparison-table .badge { margin-left: 4px; }
  .comparison-table .method-column { width: 34%; }
  .comparison-table .group-count-column { width: 12%; }
  .comparison-table tr > :not(:first-child) { text-align: right; }
  @media (max-width: 475px) {
    .comparison-table tr > * { padding: 4px 3px; }
    .comparison-table tbody th { font-size: 12px; }
    .comparison-table .badge { margin: 1px 2px 0 0; padding: 0 3px; font-size: 10px; }
    .comparison-table .method-column { width: 28%; }
    .comparison-table .group-count-column { width: 13%; }
    .comparison-table .unavailable-column { width: 23%; }
  }
  .confidence-guide { margin-top: 8px; }
  .confidence-guide summary { padding: 4px 0; }
  .export-impact { margin: 14px 0; overflow-wrap: anywhere; }
  .impact-summary { padding: 10px 12px; background: var(--surface); border: 1px solid var(--border); border-radius: 6px; }
  .impact-set { padding: 0 11px 8px; }
  .impact-set h4 { font-size: inherit; margin: 0; }
  .impact-row { padding: 8px 0; border-bottom: 1px solid var(--border); }
  .impact-row:last-child { border-bottom: 0; }
  .impact-row details summary { padding: 4px 3px; }
  .impact-row details[open] { flex: 1 1 100%; }
  .impact-results { align-items: baseline; }
  .impact-proposal { margin: 4px 0; }
  .impact-row .device-list { margin-bottom: 4px; }
  .impact-set select { max-width: 100%; }
  .acknowledge { display: flex; align-items: baseline; gap: 8px; padding: 8px 10px; border: 1px solid var(--warning); border-radius: 6px; }
  .acknowledge input { flex: none; }
  .dialog-actions { justify-content: flex-end; margin-top: 16px; position: sticky; bottom: -20px; padding: 12px 0;
    margin-bottom: -12px; border-top: 1px solid var(--border); background: var(--bg); }
  dialog { scroll-padding-bottom: 76px; }
  #groups-dialog .membership { max-height: clamp(130px, 25vh, 260px); }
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
  @media (max-width: 450px) {
    h1 { font-size: 24px; }
    #detail-filters > input, #detail-filters > select { flex: 1 1 100%; }
  }
  ${fleetCss}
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
      <button id="layout" type="button" disabled>Configure repository layout…</button>
      <button id="groups" type="button" disabled>Peer groups…</button>
      <button id="import" type="button" title="Apply expected settings from a JSON file" disabled>Import policy…</button>
      <button id="edit-policy" type="button" disabled>
        <svg aria-hidden="true" viewBox="0 0 16 16"><path d="M2 11L11.5 1.5L14.5 4.5L5 14L1.5 14.5ZM9.5 3.5L12.5 6.5"/></svg>
        Edit policy…
      </button>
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
    <p class="intro scope" id="layout-summary" hidden></p>
    <button id="restore-layout" type="button" hidden>Use repository grouping</button>
    <p class="intro" id="local-only" hidden>Open a trusted local workspace to configure peer groups, edit or import policies, or save files.</p>
    <div id="attached-policy" class="policy-binding" hidden>
      <div aria-live="polite">
        <p><span id="policy-label">Policy</span> · <strong id="policy-name"></strong></p>
        <p id="policy-scope" class="subtle"></p>
        <p id="policy-detail" class="subtle" hidden></p>
      </div>
      <button id="save-applied" class="primary" type="button" hidden>Save policy…</button>
      <button id="retry-applied" class="primary" type="button" hidden>Retry apply</button>
      <button id="remember-policy" type="button" hidden>Remember for this selection…</button>
      <button id="detach" type="button">Detach policy</button>
    </div>
    ${fleetHtml}
    <div id="group-view">
    <div class="platform-bar">
      <p id="platform-count" class="subtle" role="status"></p>
      <div id="platform-picker" hidden>
        <label class="sr-only" for="platform">Platform group</label>
        <select id="platform"></select>
      </div>
      <p id="peer-group" hidden></p>
      <div id="named-group-picker" class="row-actions" hidden>
        <label for="named-group">Peer group</label>
        <select id="named-group"></select>
      </div>
      <div id="scope-picker" class="row-actions" hidden>
        <label for="expectation-scope">Edit expectations for</label>
        <select id="expectation-scope">
          <option value="group">This peer group</option>
          <option value="platform">Platform default</option>
        </select>
      </div>
      <p id="expectation-scope-help" class="subtle" hidden></p>
    </div>
    <div class="facts" id="facts" aria-label="Capture counts"></div>
    <section id="overview" aria-labelledby="overview-title" hidden>
      <div class="overview-heading">
        <h2 id="overview-title">Setting agreement</h2>
        <div class="overview-controls">
          <label for="topic">Topic</label>
          <select id="topic">
            <option value="all">All topics</option>
            <option value="endpoints">Endpoints</option>
            <option value="notices">Notices</option>
            <option value="access">Management access</option>
          </select>
          <button id="undeclared" type="button" aria-controls="checks" aria-expanded="false" hidden></button>
        </div>
      </div>
      <p id="overview-note" class="subtle overview-note" hidden></p>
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
      <div id="detail-heading" tabindex="-1" role="region" aria-label="Selected setting details"></div>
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
  </div>
</main>
<dialog id="groups-dialog" aria-labelledby="groups-title" aria-describedby="groups-description">
  <h2 id="groups-title">Peer groups</h2>
  <p id="groups-description" class="intro subtle">Choose how captures on each platform are grouped and review membership before applying.</p>
  <div class="row-actions group-controls">
    <label for="grouping-method">Group by</label>
    <select id="grouping-method">
      <option value="platform">Platform</option>
      <option value="directory">Directory</option>
      <option value="hostname">Hostname pattern</option>
      <option value="site">Site</option>
      <option value="role">Role</option>
      <option value="site-role">Site and role</option>
      <option value="inventory">Inventory group</option>
    </select>
    <button id="load-inventory" type="button">Load inventory…</button>
    <button id="clear-inventory" type="button" hidden>Remove inventory</button>
  </div>
  <p id="inventory-status" class="intro subtle" role="status"></p>
  <div id="group-suggestion" class="row-actions intro" hidden>
    <p id="suggestion-label" class="subtle"></p>
    <button id="use-suggestion" type="button">Use suggestion</button>
  </div>
  <fieldset id="hostname-patterns" hidden>
    <legend>Hostname patterns</legend>
    <p class="subtle">Use a wildcard pattern such as syd-acc-* and give matching captures a group name.</p>
    <div id="pattern-rows"></div>
    <button id="add-pattern" type="button">Add pattern</button>
  </fieldset>
  <p id="group-warning" class="intro warning" role="status" hidden></p>
  <p id="group-overrides" class="intro warning" hidden>Changing grouping clears group overrides.</p>
  <details class="intro" id="group-comparison" hidden open>
    <summary id="comparison-title">Compare grouping methods</summary>
    <p class="subtle" id="comparison-explanation">Suggestions favor splits with at least two groups of 3+ devices on one platform while preserving coverage. Unavailable includes excluded and unassigned captures.</p>
    <table class="comparison-table" aria-labelledby="comparison-title" aria-describedby="comparison-explanation">
      <thead><tr>
        <th scope="col" class="method-column">Method</th>
        <th scope="col" class="group-count-column">Groups</th>
        <th scope="col" aria-label="Devices in groups of three or more">Devices in 3+</th>
        <th scope="col" aria-label="Devices in smaller groups">Smaller groups</th>
        <th scope="col" class="unavailable-column">Unavailable</th>
      </tr></thead>
      <tbody id="comparison-rows"></tbody>
    </table>
  </details>
  <section class="intro" aria-labelledby="membership-title">
    <h3 id="membership-title">Membership preview</h3>
    <p id="membership-status" class="subtle" role="status"></p>
    <div id="group-summary" class="status-line group-summary" tabindex="0" role="region" aria-label="Peer group sizes"></div>
    <div class="filter">
      <label class="sr-only" for="membership-query">Find a capture, group or reason</label>
      <input type="search" id="membership-query" placeholder="Find a capture, group or reason">
    </div>
    <ul id="membership-rows" tabindex="0" class="membership" aria-labelledby="membership-title" hidden></ul>
    <button id="more-members" class="more" type="button" hidden>Show more captures</button>
  </section>
  <div class="actions dialog-actions">
    <button id="cancel-groups" type="button">Cancel</button>
    <button class="primary" id="apply-groups" type="button" disabled>Apply grouping</button>
  </div>
</dialog>
<dialog id="export-dialog" aria-labelledby="export-title" aria-describedby="export-description">
  <h2 id="export-title">Export consistency policy</h2>
  <p id="export-description" class="intro subtle">Review the expected settings before saving a policy file.</p>
  <fieldset>
    <legend>Include expected settings from</legend>
    <label><input type="radio" name="export-mode" id="selected-mode" value="selected" checked> <span id="selected-mode-label">Current expected settings only</span></label>
    <label><input type="radio" name="export-mode" id="merged-mode" value="merged"> <span id="merged-mode-label">Fill settings without an expectation from this platform’s majorities</span></label>
  </fieldset>
  <p id="export-status" role="status" class="subtle"></p>
  <div id="export-preview"></div>
  <div class="actions dialog-actions">
    <button id="review-weak" type="button" class="text-button warning" hidden></button>
    <button id="cancel-export" type="button">Back to review</button>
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
    loginBanner: 'login banner',
    motdBanner: 'message of the day',
    execBanner: 'post-login banner',
  };
  const noticeDimensions = new Set(['loginBanner', 'motdBanner', 'execBanner']);
  const endpointDimensions = new Set(['ntp', 'dns', 'syslog', 'aaa']);
  const noticeModeLabels = {
    exact: ['Exact text', 'Compares the notice text as configured.'],
    hostname: ['Ignore device hostname', 'Ignores the device’s configured hostname where it appears as a standalone token.'],
    fields: ['Ignore named fields', 'Ignores single values on Location, Site, Asset, Asset ID and Device ID lines.'],
    'hostname+fields': ['Ignore hostname and named fields', 'Ignores standalone hostnames and single values on Location, Site, Asset, Asset ID and Device ID lines.'],
  };
  const isNotice = (dimension) => noticeDimensions.has(dimension);
  function displayValue(dimension, value) {
    if (!isNotice(dimension)) return value;
    const name = state.noticeNames?.[value];
    const check = view === 'fleet' ? undefined : activeGroup()?.checks.find(item => item.dimension === dimension);
    const index = check?.variants.findIndex(variant => variant.values[0] === value) ?? -1;
    if (index < 0) return name || 'Policy notice';
    const label = 'Variant ' + (index + 1);
    return name ? name + ' · ' + label : label;
  }
  function noticeDetails(key) {
    const details = node('details', undefined, 'notice-info');
    const mode = key.split(':')[0].slice(7) || 'exact';
    details.append(node('summary', 'Fingerprint'), node('p', noticeModeLabels[mode]?.[0] || 'Notice', 'subtle'),
      node('code', key));
    return details;
  }
  const topicOf = (dimension) => endpointDimensions.has(dimension) ? 'endpoints'
    : isNotice(dimension) || dimension === 'bannerDisplay' ? 'notices' : 'access';
  let state;
  let active;
  let showingExcluded = false;
  let showUndeclared = false;
  const expanded = new Set();
  const pageSize = 30;
  const pages = new Map();
  let requestSequence = 0;
  let groupRequest;
  let groupPreview;
  let peerExportRequest;
  let peerExportPreview;
  let membershipLimit = pageSize;
  let patternSequence = 0;
  let patternTimer;
  let hasPatternDraft = false;

  function send(type, fields = {}) {
    if (state) vscode.postMessage({ type, revision: state.revision, expectationsRevision: state.expectationsRevision, ...fields });
  }

  ${persistenceScript}
  ${fleetRowsScript}
  ${fleetScript}

  function absenceLabel(dimension, expected) {
    const name = absenceNames[dimension];
    if (!name) return expected ? 'Expect no explicit setting' : 'No explicit setting';
    return expected ? 'Expect no ' + name : 'No ' + name + ' configured';
  }

  function valuesBlock(dimension, values, expected = false) {
    const list = node('div', undefined, 'tokens');
    if (!values.length) list.append(node('span', absenceLabel(dimension, expected), expected ? '' : 'subtle'));
    for (const value of values) {
      if (isNotice(dimension)) list.append(node('span', displayValue(dimension, value), 'notice-name'), noticeDetails(value));
      else list.append(node('code', value));
    }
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

  const agreementGuide = 'Among comparable devices, Unanimous is 100%, Strong is 95% to under 100%, High is 80% to under 95%, and Weak is over half to under 80%. A majority requires at least three comparable devices.';

  function confidence(container, agreement, count, compared, total) {
    const key = node('div', undefined, 'status-line');
    if (agreement) key.append(badge(agreement, agreement === 'Weak' ? 'warning' : agreement === 'Unanimous' ? 'good' : ''));
    key.append(node('span', ratio(count, compared) + ' agree'));
    container.append(key, node('p', ratio(compared, total) + ' devices compared', 'subtle'));
  }

  function expectationSource(dimension) {
    if (state.hierarchy) return (exportSources[state.hierarchy.origins[dimension]] || 'No requirement') +
      (state.hierarchy.enforced?.includes(dimension) ? ' · Enforced' : '');
    if (state.peerMode) {
      if (state.overridden?.includes(dimension)) return 'Group override';
      if (state.inherited?.includes(dimension)) return 'Inherited platform default';
      return 'Platform default';
    }
    return state.policy?.vendor === state.activeVendor && state.policy.dimensions.includes(dimension) ? 'Imported' : 'Engineer';
  }

  function activeGroup() {
    return state?.report.groups.find(group => group.vendor === state.activeVendor && (!state.peerMode || group.group === state.activeGroup));
  }

  function renderPlatforms() {
    const { activeVendor, report, retainedVendors, vendors } = state;
    const counts = new Map();
    for (const group of report.groups) counts.set(group.vendor, (counts.get(group.vendor) || 0) + group.devices);
    for (const vendor of retainedVendors) if (!counts.has(vendor)) counts.set(vendor, 0);
    const options = Array.from(counts, ([vendor, devices]) => ({ vendor, devices }));
    const picker = byId('platform');
    const focused = document.activeElement === picker;
    picker.replaceChildren(...options.map(({ vendor, devices }) => {
      const option = node('option', vendors[vendor] + ' · ' +
        (devices ? plural(devices, 'device') : 'No eligible captures'));
      option.value = vendor;
      return option;
    }));
    picker.value = activeVendor || '';
    const groupOptions = (state.groupPicker || []).filter(entry => entry.vendor === activeVendor);
    const groupPicker = byId('named-group');
    const hierarchy = state.hierarchy;
    groupPicker.labels[0].textContent = hierarchy ? 'Device' : 'Peer group';
    byId('overview-title').textContent = hierarchy ? 'Device requirements' : 'Setting agreement';
    document.querySelector('th.status-column').textContent = hierarchy ? 'Evidence' : 'Peer status';
    document.querySelector('th.majority-column').textContent = hierarchy ? 'Observed setting' : 'Observed majority';
    document.querySelector('th.policy-column').textContent = state.readOnly ? 'Current policy' : 'Expected matches';
    groupPicker.replaceChildren(...groupOptions.map(({ group, count }) => {
      const option = node('option', group + ' · ' + (count ? plural(count, 'device') : 'No eligible captures'));
      option.value = group;
      return option;
    }));
    groupPicker.value = state.activeGroup || '';
    byId('named-group-picker').hidden = !state.peerMode || !groupOptions.length;
    byId('scope-picker').hidden = state.readOnly || !!hierarchy || !state.peerMode || !activeVendor;
    byId('expectation-scope').value = state.scopeMode || 'group';
    byId('expectation-scope').options[0].disabled = !state.activeGroup;
    const help = byId('expectation-scope-help');
    help.hidden = state.readOnly || !state.peerMode || !activeVendor;
    help.textContent = hierarchy
      ? [hierarchy.site, hierarchy.role, hierarchy.order?.map(key => exportSources[key]).join(' → '), 'Use Edit policy… to change inherited requirements.'].filter(Boolean).join(' · ')
      : state.scopeMode === 'platform'
      ? 'Platform defaults apply to this platform’s groups unless a group override exists.'
      : 'Group overrides apply only to the selected peer group.';
    const platformCount = new Set(report.groups.map(group => group.vendor)).size;
    byId('platform-count').textContent = state.peerMode
      ? [plural(platformCount, 'platform'), plural(report.groups.length, hierarchy ? 'device' : 'peer group')].join(' · ')
      : plural(platformCount, 'platform group');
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
    focusDetail();
  }

  function focusDetail() {
    const details = byId('detail-heading');
    details.focus({ preventScroll: true });
    details.scrollIntoView({ block: 'start' });
  }

  function needsReview(check) {
    return check.status === 'outliers' || check.status === 'no-majority' ||
      check.unassessed.length || check.vtyIssues?.length || state.policyMatches[check.dimension]?.mismatches ||
      peerSetting(check.dimension)?.mismatched;
  }

  function overviewChecks(checks) {
    const topic = byId('topic').value;
    const matchesTopic = (check) => topic === 'all' || topicOf(check.dimension) === topic;
    const undeclared = (check) => !endpointDimensions.has(check.dimension) && check.dimension !== 'managementAcl' &&
      state.expected[check.dimension] === undefined && !peerSetting(check.dimension)?.rules.length &&
      !needsReview(check) && !check.variants.some((variant) => variant.values.length);
    const hiddenCount = checks.filter((check) => matchesTopic(check) && undeclared(check)).length;
    const toggle = byId('undeclared');
    toggle.hidden = !hiddenCount;
    toggle.textContent = (showUndeclared ? 'Hide ' : 'Show ') + hiddenCount + ' undeclared';
    toggle.setAttribute('aria-expanded', String(showUndeclared));
    const focused = document.activeElement === toggle;
    if (focused && toggle.hidden) byId('topic').focus();
    const visible = checks.filter((check) => needsReview(check) || matchesTopic(check) && (showUndeclared || !undeclared(check)));
    const note = byId('overview-note');
    const carriesDrift = visible.some((check) => !matchesTopic(check));
    note.hidden = visible.length > 0 && !carriesDrift;
    note.textContent = visible.length ? 'Settings that need review stay visible across topics.' : 'No settings in this topic are shown.';
    byId('checks').closest('.table-wrap').hidden = !visible.length;
    return visible;
  }

  function renderToolbar() {
    const { report, expected, scopeLabel, policy: attachment } = model;
    byId('loading').hidden = true;
    byId('content').hidden = false;
    byId('scope').textContent = 'Scope · ' + (scopeLabel || 'Explorer selection');
    byId('snapshot-info').textContent = model.generatedAt
      ? 'Saved files · ' + new Date(model.generatedAt).toLocaleString() + ' · ' + model.securityCoverage : '';
    const attached = model.peerFile || attachment;
    const localHierarchy = !!model.hierarchy && !attached;
    byId('detach').textContent = localHierarchy ? 'Leave hierarchy' : 'Detach policy';
    const value = model.persistence;
    const status = policyStatus(value || {});
    byId('attached-policy').hidden = !attached && !localHierarchy && !status.summary && !status.detail;
    byId('detach').hidden = !attached && !localHierarchy;
    byId('policy-label').textContent = value?.unsaved ? 'Applied to this review' : attached ? 'In use' : 'Policy';
    byId('policy-name').textContent = value?.unsaved ? 'Not saved' : value?.file || attached?.name || (localHierarchy ? 'Not saved' : 'No file selected');
    byId('policy-name').classList.toggle('warning', !!value?.unsaved);
    byId('policy-detail').textContent = status.detail;
    byId('policy-detail').hidden = !status.detail;
    byId('save-applied').hidden = !status.save;
    byId('save-applied').title = 'Save the applied policy. Newer editor changes stay in the draft.';
    byId('retry-applied').hidden = !value?.retry;
    byId('remember-policy').hidden = !status.remember;
    byId('policy-scope').textContent = model.peerFile
      ? [model.peerFile.scope, model.peerFile.modified ? 'Edited' : 'As imported',
        model.missingGroups?.length ? plural(model.missingGroups.length, model.hierarchy ? 'device' : 'policy group') + ' without eligible captures' : '']
        .filter(Boolean).join(' · ')
      : attachment ? model.vendors[attachment.vendor] + ' · ' + attachment.scope +
      ' · ' + (attachment.modified ? 'Edited' : 'As imported') +
      (report.groups.some(group => group.vendor === attachment.vendor) ? '' : ' · No eligible captures') : '';
    if (value) {
      const missing = model.missingGroups?.length;
      byId('policy-scope').textContent = missing ? plural(missing, model.hierarchy ? 'device' : 'policy group') + ' without eligible captures' : '';
    }
    byId('refresh').disabled = false;
    const local = model.policyFilesAvailable === true;
    const required = 'Open a trusted local workspace to configure peer groups, edit or import policies, or save files.';
    byId('layout').disabled = !local || !model.canConfigureLayout;
    byId('layout').title = !local ? required : !model.canConfigureLayout
      ? 'Choose a single folder to map its repository layout' : 'Map folder names, group peers and exclude paths before scanning';
    const layoutNote = byId('layout-summary');
    byId('restore-layout').hidden = !model.canRestoreLayout || !local;
    layoutNote.hidden = !model.layoutFields && !model.layoutExcluded;
    layoutNote.textContent = [
      model.layoutFields?.length ? (model.layoutActive ? 'Peer comparison by ' + model.layoutFields.join(' + ')
        : 'Policy or manual groups override layout grouping') : 'Repository layout',
      (model.layoutExcluded || 0) + ' excluded before scanning',
      model.layoutUnresolved ? plural(model.layoutUnresolved, 'path') + (model.layoutUnresolved === 1 ? ' needs' : ' need') + ' review in Configure repository layout' : '',
    ].filter(Boolean).join(' · ');
    byId('groups').hidden = !!model.hierarchy;
    byId('groups').disabled = !!model.hierarchy || !local || !model.grouping;
    byId('groups').title = local ? 'Preview and configure capture membership' : required;
    byId('import').disabled = !local || !(report.groups.length || model.hasSources);
    byId('import').title = !local ? required : (report.groups.length || model.hasSources) ? 'Apply expected settings to a matching platform' : 'Choose eligible captures first';
    byId('edit-policy').disabled = !local || !report.groups.length;
    byId('edit-policy').title = !local ? required : !report.groups.length ? 'Choose eligible captures first'
      : view === 'fleet' || view === 'comparison' ? 'Open the policy for this selection'
      : 'Edit the selected setting in the policy editor';
    byId('detach').disabled = model.canDetachPolicy === false;
    byId('export-report').disabled = !local;
    byId('export-report').title = local ? 'Export this review as HTML or Excel' : required;
    byId('export').disabled = !local || (!model.peerMode && !Object.keys(expected).length && !model.suggested?.length);
    byId('export').title = !local ? required : byId('export').disabled ? 'Choose an expected variant first' : 'Preview expected settings for JSON export';
    byId('local-only').hidden = local;
  }

  function render() {
    renderToolbar();
    renderFleetControls();
    if (view === 'fleet') return;
    const { report, expected, labels, skipped } = state;
    const group = activeGroup();
    const checks = group ? group.checks : [];
    const visible = overviewChecks(checks);
    if (!visible.some((check) => check.dimension === active)) {
      active = visible.find(needsReview)?.dimension || visible[0]?.dimension;
    }
    const inGroup = group?.devices || 0;
    renderPlatforms();
    const facts = byId('facts');
    facts.replaceChildren();
    if (state.hierarchy) addFact(facts, inGroup, 'Selected device');
    else addFact(facts, inGroup, state.peerMode ? 'Devices in this peer group' : 'Devices in this platform');
    addFact(facts, report.excluded.length, state.layoutExcluded ? 'Outside peer comparison' : 'Excluded captures');
    addFact(facts, skipped, 'Skipped by filename');
    const withDifferences = checks.filter(check => state.policyMatches[check.dimension]?.mismatches).length;
    if (state.readOnly) addFact(facts, checks.filter(check => check.majority).length, 'Settings with a majority');
    else addFact(facts, Object.keys(expected).length, (state.hierarchy ? 'Requirements on this device' : 'Expected settings') +
      (withDifferences ? ' · ' + withDifferences + ' with differences' : ''));
    byId('overview').hidden = checks.length === 0;
    byId('checks').replaceChildren();
    for (const check of visible) {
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
      if (state.hierarchy) {
        if (check.compared) badges.append(badge('Observed'));
      } else if (check.status !== 'consistent' || !check.unassessed.length) {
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
      status.append(narrowLabel(state.hierarchy ? 'Evidence' : 'Peer status'), badges);
      const majority = node('td', undefined, 'agreement');
      majority.setAttribute('role', 'cell');
      majority.append(narrowLabel(state.hierarchy ? 'Observed setting' : 'Observed majority'));
      if (state.hierarchy) {
        const observation = check.variants[0];
        majority.append(observation ? valuesBlock(check.dimension, observation.values) : node('span', 'Unassessed', 'subtle'));
      } else if (check.majority) {
        confidence(majority, check.agreement, check.majority.count, check.compared, check.compared + check.unassessed.length);
        const bar = node('progress');
        bar.max = check.compared;
        bar.value = check.majority.count;
        bar.setAttribute('aria-label', labels[check.dimension] + ' majority agreement');
        majority.append(bar, valuesBlock(check.dimension, check.majority.values));
      } else {
        majority.append(node('span', ratio(check.compared, check.compared + check.unassessed.length) + ' devices compared', 'subtle'));
      }
      const comparison = state.policyMatches[check.dimension];
      const expectedValues = expected[check.dimension];
      const policy = node('td', undefined, 'policy-column');
      policy.setAttribute('role', 'cell');
      policy.append(narrowLabel(state.readOnly ? 'Current policy' : 'Expected matches'));
      if (state.readOnly) policyCell(policy, peerSetting(check.dimension));
      else if (expectedValues === undefined) policy.append(node('span', state.hierarchy ? 'Unchecked · no requirement' : 'No expectation', 'subtle'));
      else {
        const counts = node('div', undefined, 'status-line');
        counts.append(node('span', check.compared ? ratio(comparison.matches, check.compared) + ' match' : 'No comparable devices'));
        if (state.peerMode) counts.append(badge(expectationSource(check.dimension)));
        const differs = comparison.mismatches;
        if (differs) counts.append(badge(plural(differs, 'differs', 'differ') + ' from expected', 'warning'));
        policy.append(counts, valuesBlock(check.dimension, expectedValues, true));
      }
      row.append(setting, status, majority, policy);
      byId('checks').append(row);
    }
    const exclusionLabel = state.layoutExcluded ? 'Outside peer comparison' : 'Excluded captures';
    byId('excluded-title').textContent = exclusionLabel;
    byId('excluded-tab').textContent = exclusionLabel + ' (' + report.excluded.length.toLocaleString() + ')';
    byId('excluded-tab').setAttribute('aria-pressed', String(showingExcluded));
    byId('details-tab').setAttribute('aria-pressed', String(!showingExcluded));
    byId('details').hidden = showingExcluded;
    byId('exclusions').hidden = !showingExcluded;
    if (showingExcluded) renderExcluded();
    else if (checks.length && !visible.length) {
      byId('detail-heading').replaceChildren();
      byId('detail-filters').hidden = true;
      byId('detail-results').replaceChildren();
    } else renderDetail(checks.find((check) => check.dimension === active));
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
    const expected = state.expected[dimension];
    const setting = valuesBlock(dimension, expected, true);
    if (isNotice(dimension) && expected.length) {
      const saved = state.noticeTextAvailable?.includes(expected[0]);
      note += saved ? ' · Approved text saved' : ' · Fingerprint only';
      if (state.canViewNotices) {
        const view = button(saved ? 'View approved text' : 'Find matching sample', () => send('viewExpectedNotice', { dimension }));
        if (!saved) view.title = 'Look for this fingerprint in a local capture from the current review.';
        setting.append(view);
      }
    }
    if (!state.peerMode) {
      const clear = button('Clear expectation', () => send('remove', { dimension }), 'text-button');
      clear.setAttribute('aria-label', 'Clear expectation for ' + state.labels[dimension]);
      return panel(label, note, setting, expectationSource(dimension), clear);
    }
    const editsDefault = state.scopeMode === 'platform';
    const targetValues = (editsDefault ? state.platformExpected : state.groupExpected)?.[dimension];
    const effective = panel(label, note, setting, expectationSource(dimension));
    if (state.hierarchy || targetValues === undefined) return effective;
    const clearLabel = editsDefault ? 'Clear platform default'
      : state.platformExpected?.[dimension] !== undefined ? 'Reset to platform default' : 'Clear group override';
    const clear = button(clearLabel, () => send('remove', { dimension, scopeMode: state.scopeMode }), 'text-button');
    clear.setAttribute('aria-label', clearLabel + ' for ' + state.labels[dimension]);
    if (!editsDefault || !state.overridden?.includes(dimension)) {
      effective.lastElementChild.append(clear);
      return effective;
    }
    const stack = node('div');
    stack.append(effective, panel('Platform default', 'A group override is active here',
      valuesBlock(dimension, targetValues, true), undefined, clear));
    return stack;
  }

  function noticeModeControl(check, restoreFocus) {
    const mode = check.noticeMode || 'exact';
    const locked = state.expected[check.dimension] !== undefined;
    const wrapper = node('div', undefined, 'notice-mode');
    const label = node('label', 'Comparison mode');
    label.htmlFor = 'notice-mode';
    const select = node('select');
    select.id = 'notice-mode';
    select.disabled = locked || state.readOnly || !!state.hierarchy;
    select.setAttribute('aria-describedby', 'notice-mode-hint');
    for (const [value, [label]] of Object.entries(noticeModeLabels)) {
      const option = node('option', label);
      option.value = value;
      select.append(option);
    }
    select.value = mode;
    select.addEventListener('change', () => {
      const chosen = select.value;
      select.value = mode;
      send('setNoticeMode', { dimension: check.dimension, mode: chosen });
    });
    const hints = [noticeModeLabels[mode][1], 'Line endings, trailing spaces and surrounding blank lines are normalized.'];
    if ((state.hierarchy || locked) && state.policyFilesAvailable) hints.push('Use Edit policy to change the mode.');
    if (state.canViewNotices) {
      hints.push('View text opens the listed example locally, even when filtered.');
      if (mode !== 'exact') hints.push('Preview ignored text highlights substitutions. Comparisons use the resulting text.');
    } else hints.push('Viewing text requires a trusted local workspace and local captures.');
    const hint = node('details', undefined, 'notice-info');
    hint.id = 'notice-mode-hint';
    hint.append(node('summary', 'How text comparison works'), node('p', hints.join(' '), 'subtle'));
    wrapper.append(label, select, hint);
    if (restoreFocus && !select.disabled) queueMicrotask(() => select.focus({ preventScroll: true }));
    return wrapper;
  }

  function renderDetail(check) {
    const heading = byId('detail-heading');
    const noticeModeFocused = document.activeElement?.id === 'notice-mode';
    heading.replaceChildren();
    byId('detail-filters').hidden = !check;
    if (!check) {
      const vendor = state.activeVendor && state.vendors[state.activeVendor];
      heading.append(node('h2', state.peerMode && state.activeGroup
        ? 'No eligible captures for ' + state.activeGroup : vendor ? 'No eligible ' + vendor + ' captures' : 'No comparable peer group'));
      for (const dimension of state.dimensions) {
        if (state.expected[dimension] === undefined) continue;
        heading.append(expectationPanel(state.labels[dimension], dimension, 'No comparable devices'));
      }
      const guidance = [];
      if (vendor && state.report.groups.length) guidance.push(state.hierarchy ? 'Choose another device to see its evidence.' : state.peerMode
        ? 'Choose another peer group to see its evidence.' : 'Choose another platform group to see its evidence.');
      if (state.layoutExcluded) guidance.push('Open Configure repository layout and choose Excluded to review files skipped before scanning.');
      if (state.report.excluded.length) guidance.push(state.layoutExcluded
        ? 'See Outside peer comparison for captures that could not be compared.' : 'Review Excluded captures for details about this selection.');
      if (state.skipped) guidance.push('Folder discovery skipped unrecognised filenames. Run Check Configuration Consistency and choose Select files… to include them directly.');
      if (!guidance.length) guidance.push('No captures found. Run Check Configuration Consistency and choose a different folder or select saved files.');
      byId('detail-results').replaceChildren(node('p', guidance.join(' '), 'empty'));
      return;
    }
    const title = node('div', undefined, 'detail-heading');
    const main = node('div');
    if (state.hierarchy) {
      main.append(node('p', [platformName(state.activeVendor), state.hierarchy.site, state.hierarchy.role, state.activeGroup].join(' → '), 'subtle'));
    } else if (state.readOnly) {
      main.append(node('p', [platformName(state.activeVendor), state.activeGroup, 'Peer comparison'].filter(Boolean).join(' · '), 'subtle'));
    } else if (state.peerMode) {
      main.append(node('p', platformName(state.activeVendor) + ' · ' + state.activeGroup +
        (state.scopeMode === 'platform' ? ' · Editing defaults for all groups on this platform' : ' · Editing this group'), 'subtle'));
    }
    main.append(node('h2', state.labels[check.dimension]));
    main.append(node('p', plural(check.compared, 'comparable device') + ' · ' +
      plural(check.unassessed.length, 'unassessed device') + ' · ' +
      plural(check.variants.length, 'observed variant'), 'subtle'));
    if (check.dimension === 'managementAcl') {
      main.append(node('p', 'Peer comparisons and policy matching use only the exact set of inbound VTY ACL bindings configured on each device.', 'subtle'));
    }
    title.append(main);
    if (model.fleet) title.append(button('Back to fleet coverage', () => showView('fleet'), 'text-button'));
    if (!state.readOnly && state.policyFilesAvailable && ${JSON.stringify(editableSettings)}.includes(check.dimension)) {
      const edit = button('Edit policy…', () => send('editor', {dimension: check.dimension}));
      edit.setAttribute('aria-label', 'Edit policy for ' + state.labels[check.dimension]);
      title.append(edit);
    }
    heading.append(title);
    if (isNotice(check.dimension)) heading.append(noticeModeControl(check, noticeModeFocused));
    const peerPolicy = peerSetting(check.dimension);
    if (peerPolicy) {
      const section = node('div', undefined, 'requirements');
      const results = node('div');
      renderRequirements(results, peerPolicy);
      section.append(node('h3', 'Current policy for this peer group'), results);
      heading.append(section);
    } else if (state.readOnly && !state.peer?.paths.length) {
      heading.append(node('p', 'No devices in this peer group are eligible for policy review.', 'subtle'));
    }
    if (check.majority) {
      const observed = panel('Observed majority', ratio(check.majority.count, check.compared) + ' agree · ' +
        ratio(check.compared, check.compared + check.unassessed.length) + ' devices compared',
        valuesBlock(check.dimension, check.majority.values), check.agreement);
      const guide = node('details', undefined, 'confidence-guide');
      guide.append(node('summary', 'How majority strength is calculated'), node('p', agreementGuide, 'subtle'));
      heading.append(observed, guide);
    } else if (!state.hierarchy) {
      const note = check.status === 'insufficient'
        ? 'At least three comparable devices are needed to establish a majority.'
        : 'A majority requires more than half of comparable devices to share the same variant.';
      heading.append(node('p', note, 'subtle'));
    }
    const expected = state.expected[check.dimension];
    const comparison = state.policyMatches[check.dimension];
    if (!state.readOnly && expected === undefined) {
      heading.append(panel('Expected setting', 'No expectation', node('span', state.hierarchy ? 'Choose Edit policy… to add a requirement.' : 'Choose an observed variant below.', 'subtle')));
    } else if (!state.readOnly) {
      const note = state.hierarchy
        ? !check.compared ? 'Unassessed' : comparison.mismatches ? 'Mismatch' : 'Matches'
        : check.compared ? ratio(comparison.matches, check.compared) + ' comparable devices match' : 'No comparable devices';
      heading.append(expectationPanel('Expected setting', check.dimension, note));
    }
    const filter = byId('status');
    byId('vty-status-options').hidden = check.dimension !== 'managementAcl';
    for (const option of filter.options) {
      option.disabled = (!!state.hierarchy && ['majority', 'outlier'].includes(option.value)) || (isVtyIssue(option.value) && check.dimension !== 'managementAcl') ||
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

  // One reference picker per setting keeps every pair comparable without one picker per card.
  const noticeReferences = new WeakMap();
  function noticeComparison(check) {
    if (!state.canViewNotices || !isNotice(check.dimension)) return;
    const { dimension, variants } = check;
    const expected = state.expected[dimension]?.[0];
    const examples = variants.flatMap((variant, index) => variant.values.length ? [index] : []);
    const hasAlternative = expected && examples.some(index => variants[index].values[0] !== expected);
    if (examples.length < 2 && !hasAlternative) return;
    const control = node('div', undefined, 'row-actions notice-reference');
    const label = node('label', 'Compare with');
    const select = node('select');
    select.id = label.htmlFor = 'notice-reference';
    const add = (value, title) => {
      const option = node('option', title);
      option.value = value;
      select.append(option);
    };
    if (hasAlternative) add('expected', 'Expected · ' + displayValue(dimension, expected));
    for (const index of examples) {
      const variant = variants[index];
      add(index, displayValue(dimension, variant.values[0]) + ' · ' + plural(variant.devices.length, 'device') +
        (same(variant.values, check.majority?.values) ? ' · Majority' : ''));
    }
    if (noticeReferences.has(check)) select.value = noticeReferences.get(check);
    select.addEventListener('change', () => {
      noticeReferences.set(check, select.value);
      renderDeviceResults(check);
      byId('notice-reference')?.focus({ preventScroll: true });
    });
    control.append(label, select);
    return { control, base: select.value };
  }

  function noticeActions(actions, check, index, label, base) {
    const fields = { dimension: check.dimension, variant: index };
    if (state.readOnly) fields.comparison = {vendor: state.activeVendor, group: state.activeGroup};
    const view = button('View text', () => send('viewNotice', fields));
    view.setAttribute('aria-label', 'View text for ' + label);
    actions.append(view);
    if (check.noticeMode && check.noticeMode !== 'exact') {
      const preview = button('Preview ignored text', () => send('previewNotice', fields), 'text-button');
      preview.setAttribute('aria-label', 'Preview ignored text for ' + label);
      actions.append(preview);
    }
    if (base === undefined || base === String(index) ||
        (base === 'expected' && state.policyMatches[check.dimension]?.variantMatches[index])) return;
    const target = base === 'expected' ? 'expected' : 'variant ' + (Number(base) + 1);
    const compare = button('Compare with ' + target, () => base === 'expected'
      ? send('compareExpectedNotice', fields) : send('compareNotice', { ...fields, base: Number(base) }));
    compare.setAttribute('aria-label', 'Compare ' + label + ' with ' + target);
    actions.append(compare);
  }

  function variantCard(check, variant, index, devices, query, reveal, isMajority, isExpected, reference) {
    const card = node('article', undefined, isNotice(check.dimension) ? 'card notice-card' : 'card');
    const header = node('div', undefined, 'variant-head');
    const setting = node('div');
    const badges = node('div', undefined, 'status-line');
    badges.append(node('span', plural(variant.devices.length, 'device'), 'subtle'));
    if (state.hierarchy && state.policyMatches[check.dimension]?.mismatches) badges.append(badge('Differs from expected', 'warning'));
    if (isMajority) badges.append(badge('Majority', 'good'));
    else if (check.majority) badges.append(badge('Outlier variant', 'warning'));
    if (isExpected) badges.append(badge('Matches expected'));
    if (reference === String(index)) badges.append(badge('Comparison reference'));
    setting.append(valuesBlock(check.dimension, variant.values), badges);
    header.append(setting);
    const actions = node('div', undefined, 'row-actions');
    const label = variant.values.map((value) => displayValue(check.dimension, value)).join(', ');
    if (state.canViewNotices && isNotice(check.dimension) && variant.values.length) {
      setting.append(node('p', 'Example · ' + variant.devices[0].deviceId, 'source-line subtle'));
      noticeActions(actions, check, index, label, reference);
    }
    const scopeValues = (state.scopeMode === 'platform' ? state.platformExpected : state.groupExpected)?.[check.dimension];
    const canChoose = state.peerMode ? !same(scopeValues, variant.values) : !isExpected;
    if (canProposeVariant()) {
      actions.append(proposeButton(check.dimension, index, label));
    } else if (canChoose && !state.hierarchy && !state.readOnly) {
      const target = state.scopeMode === 'platform' ? 'platform default' : 'group override';
      const choose = button(state.peerMode ? 'Set ' + target : variant.values.length ? 'Set as expected' : absenceLabel(check.dimension, true),
        () => send('choose', { dimension: check.dimension, variant: index, ...(state.peerMode ? { scopeMode: state.scopeMode } : {}) }));
      if (state.peerMode) choose.setAttribute('aria-label', 'Set ' + target + ' to ' + (label || absenceLabel(check.dimension, false)));
      else if (variant.values.length) choose.setAttribute('aria-label', 'Set ' + label + ' as expected');
      actions.append(choose);
    }
    if (actions.childNodes.length) header.append(actions);
    card.append(header, expandable(devices, check.dimension + ':' + JSON.stringify(variant.values), query, reveal));
    return card;
  }

  function frequencyPanel(check) {
    const aside = node('aside', undefined, 'card');
    const heading = node('div', undefined, 'aside-head');
    heading.append(node('h3', isNotice(check.dimension) ? 'Notice usage' : 'Individual value usage'),
      node('p', check.dimension === 'managementAcl' ? 'Comparable devices using each VTY binding' :
        isNotice(check.dimension) ? 'Comparable devices using each notice' : 'Comparable devices using each value', 'subtle'));
    aside.append(heading);
    const absent = isNotice(check.dimension) && check.variants.find(variant => !variant.values.length);
    if (absent) {
      const row = node('div', undefined, 'frequency');
      row.append(node('span', absenceLabel(check.dimension, false), 'subtle'),
        node('span', ratio(absent.devices.length, check.compared)));
      aside.append(row);
    } else if (!check.frequencies.length) {
      aside.append(node('p', 'No explicit values observed.', 'frequency subtle'));
    }
    const rows = node('div');
    function renderFrequencies(limit) {
      rows.replaceChildren();
      for (const usage of check.frequencies.slice(0, limit)) {
        const row = node('div', undefined, 'frequency');
        row.append(node(isNotice(check.dimension) ? 'span' : 'code', displayValue(check.dimension, usage.value)),
          node('span', ratio(usage.count, check.compared)));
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
    if (canProposeVariant() && check.variants.length) {
      variants.append(node('p', 'Use in policy… lets you choose a scope and review the change before applying it.', 'subtle'));
    }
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
    const reference = shown.some(item => item.variant.values.length) && noticeComparison(check);
    if (reference) variants.append(reference.control);
    const reveal = Boolean(query) && shown.reduce((sum, item) => sum + item.devices.length, 0) <= 10;
    const cards = node('div');
    const pageKey = 'variants:' + check.dimension + ':' + status;
    function renderVariants() {
      cards.replaceChildren();
      const limit = pages.get(pageKey) || pageSize;
      for (const row of shown.slice(0, limit)) {
        cards.append(variantCard(check, row.variant, row.index, row.devices, query, reveal, row.isMajority, row.isExpected, reference?.base));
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
      results.replaceChildren(node('p', state.report.excluded.length ? 'No excluded captures match your search.' : state.layoutExcluded ? 'No additional captures were excluded from comparison.' : 'No captures were excluded.', 'empty'));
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

  function addPattern(pattern = '', group = '') {
    const row = node('div', undefined, 'pattern-row');
    const id = ++patternSequence;
    for (const [key, labelText, value, example] of [
      ['pattern', 'Pattern', pattern, 'syd-acc-*'],
      ['group', 'Group name', group, 'Sydney access'],
    ]) {
      const input = node('input');
      input.id = 'hostname-' + key + '-' + id;
      input.value = value;
      input.placeholder = example;
      input.addEventListener('input', () => {
        clearTimeout(patternTimer);
        invalidateMembership();
        patternTimer = setTimeout(() => requestGroups(), 250);
      });
      const label = node('label', labelText);
      label.htmlFor = input.id;
      label.append(input);
      row.append(label);
    }
    const remove = button('Remove pattern', () => {
      const sibling = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      (sibling?.querySelector('input') || byId('add-pattern')).focus();
      requestGroups();
    });
    remove.setAttribute('aria-label', 'Remove hostname pattern ' + id);
    row.append(remove);
    byId('pattern-rows').append(row);
    return row;
  }

  function readPatterns() {
    return Array.from(byId('pattern-rows').children, row => {
      const [pattern, group] = row.querySelectorAll('input');
      return { pattern: pattern.value.trim(), group: group.value.trim() };
    });
  }

  function invalidateMembership() {
    groupRequest = undefined;
    groupPreview = undefined;
    membershipLimit = pageSize;
    byId('membership-status').textContent = 'Refreshing membership preview…';
    byId('group-summary').replaceChildren();
    byId('group-comparison').hidden = true;
    byId('group-warning').hidden = true;
    byId('group-suggestion').hidden = true;
    byId('membership-rows').hidden = true;
    byId('more-members').hidden = true;
    byId('apply-groups').disabled = true;
  }

  function requestGroups(type = 'previewGroups', useDraft = hasPatternDraft, clearInventory = false) {
    clearTimeout(patternTimer);
    if (!byId('groups-dialog').open) return;
    const by = byId('grouping-method').value;
    const hostname = by === 'hostname';
    byId('hostname-patterns').hidden = !hostname;
    invalidateMembership();
    const requestId = ++requestSequence;
    const loadingInventory = type === 'loadInventory';
    byId('load-inventory').disabled = loadingInventory;
    byId('clear-inventory').disabled = loadingInventory;
    byId('grouping-method').disabled = loadingInventory;
    groupRequest = { requestId, by, preservePatterns: hostname && useDraft };
    send(type, { by, requestId, clearInventory, ...(useDraft ? { patterns: readPatterns() } : {}) });
  }

  function memberStatus(row) {
    if (row.group) return row.group;
    return row.status === 'unassigned' || (!row.status && row.vendor) ? 'Unassigned' : 'Excluded';
  }

  function renderMembers() {
    if (!groupPreview) return;
    const query = byId('membership-query').value.trim().toLowerCase();
    const rows = groupPreview.rows.filter(row => [row.deviceId, row.hostname, platformName(row.vendor),
      memberStatus(row), row.reason].some(text => text?.toLowerCase().includes(query)));
    const list = byId('membership-rows');
    list.replaceChildren(...rows.slice(0, membershipLimit).map(row => {
      const item = node('li');
      const description = [platformName(row.vendor), memberStatus(row), row.reason].filter(Boolean);
      item.append(node('strong', row.hostname || row.deviceId));
      if (row.hostname && row.hostname !== row.deviceId) item.append(node('span', ' · ' + row.deviceId, 'subtle'));
      item.append(node('p', description.join(' · '), 'subtle'));
      return item;
    }));
    list.hidden = !rows.length;
    byId('more-members').hidden = rows.length <= membershipLimit;
    byId('membership-status').textContent = rows.length
      ? 'Showing ' + ratio(Math.min(membershipLimit, rows.length), rows.length) + ' captures'
      : query ? 'No captures match your search.' : 'No captures to preview.';
  }

  function platformName(vendor) {
    return vendor ? state.vendors[vendor] || vendor : '';
  }

  function methodName(by) {
    return Array.from(byId('grouping-method').options).find(option => option.value === by)?.textContent || by;
  }

  function previewGrouping(by) {
    const method = byId('grouping-method');
    method.value = by;
    method.focus();
    requestGroups();
  }

  function showGroupingComparison({ comparisons = [], by, suggestion }) {
    byId('group-comparison').hidden = !comparisons.length;
    byId('comparison-rows').replaceChildren(...comparisons.map(comparison => {
      const row = node('tr');
      const method = node('th');
      method.scope = 'row';
      const name = methodName(comparison.by);
      const current = comparison.by === by;
      const suggested = comparison.by === suggestion;
      if (current) row.setAttribute('aria-current', 'true');
      const choice = current ? node('span', name) :
        button(name, () => previewGrouping(comparison.by), 'text-button');
      if (!current) choice.setAttribute('aria-label', 'Preview ' + name + ' grouping' + (suggested ? ' (suggested)' : ''));
      method.append(choice);
      if (current) method.append(badge('Previewing'));
      if (suggested) method.append(badge('Suggested'));
      row.append(method, ...[comparison.groups, comparison.comparable, comparison.insufficient, comparison.excluded]
        .map(count => node('td', count.toLocaleString())));
      return row;
    }));
  }

  function showGroupPreview(payload) {
    groupPreview = payload;
    byId('load-inventory').disabled = false;
    byId('clear-inventory').disabled = false;
    byId('grouping-method').disabled = false;
    const { suggestion, rows, by, hasInventory, hasOverrides, warning, canApply } = payload;
    if (by === 'hostname' && !groupRequest.preservePatterns) {
      byId('pattern-rows').replaceChildren();
      for (const { pattern, group } of payload.patterns || []) addPattern(pattern, group);
      hasPatternDraft = true;
    }
    const choice = Array.from(byId('grouping-method').options).find(option => option.value === suggestion);
    byId('group-suggestion').hidden = !choice || suggestion === by;
    byId('suggestion-label').textContent = choice ? 'Suggested for these captures · ' + choice.textContent : '';
    byId('clear-inventory').hidden = !hasInventory;
    byId('clear-inventory').textContent = payload.layoutInventory ? 'Ignore folder mapping' : 'Remove inventory';
    byId('inventory-status').textContent = payload.layoutInventory ? 'Using site, role and group labels from the repository layout.'
      : hasInventory ? 'Inventory limits membership to listed paths for every grouping method.'
      : ['site', 'role', 'site-role'].includes(by) ? 'Inferred from hostnames such as syd-access-01. Load an inventory for explicit assignments.'
        : by === 'inventory' ? 'Use a JSON inventory with a peerGroup for each capture.' : '';
    byId('group-warning').hidden = !warning;
    byId('group-warning').textContent = warning || '';
    byId('group-overrides').hidden = !hasOverrides;
    const counts = new Map();
    for (const row of rows) {
      const key = JSON.stringify([row.vendor, row.group, row.status]);
      if (!counts.has(key)) counts.set(key, { row, count: 0 });
      counts.get(key).count++;
    }
    byId('group-summary').replaceChildren(...Array.from(counts.values(), ({ row, count }) => {
      const label = [platformName(row.vendor), memberStatus(row), plural(count, 'capture')].filter(Boolean);
      if (row.group && count < 3) label.push('Too few peers for a majority');
      return badge(label.join(' · '), !row.group || count < 3 ? 'warning' : '');
    }));
    byId('apply-groups').disabled = !canApply;
    showGroupingComparison(payload);
    renderMembers();
  }

  function openGroups() {
    const dialog = byId('groups-dialog');
    if (dialog.open || byId('groups').disabled) return;
    byId('grouping-method').value = state.grouping.by;
    byId('group-comparison').open = true;
    byId('membership-query').value = '';
    byId('inventory-status').textContent = '';
    byId('group-overrides').hidden = true;
    byId('pattern-rows').replaceChildren();
    hasPatternDraft = false;
    dialog.showModal();
    requestGroups('previewGroups', false);
    byId('grouping-method').focus();
  }

  const exportSources = { global: 'Global', vendor: 'Vendor', site: 'Site', role: 'Role', device: 'Device', platform: 'Platform default', group: 'Group override', majority: 'Majority', expected: 'Current expectation' };
  const impactBuckets = { matched: 'Match', mismatched: 'Differ', unassessed: 'Unassessed' };
  const impactEvidence = new Map();

  function requestExportPreview() {
    const mode = exportMode();
    byId('export-description').textContent = model.hierarchy
      ? 'Version 3 keeps the full hierarchy. Review the effective settings for each device before saving.'
      : state.peerMode
      ? 'Review the proposed version 2 policy across platforms and peer groups before saving.'
      : 'Review the proposed version 1 policy for ' + platformName(state.activeVendor) + ' before saving.';
    byId('confirm-export').disabled = true;
    byId('review-weak').hidden = true;
    byId('export-preview').replaceChildren();
    byId('export-status').className = 'subtle';
    byId('export-status').textContent = 'Loading policy preview…';
    peerExportPreview = undefined;
    impactEvidence.clear();
    peerExportRequest = { requestId: ++requestSequence, mode };
    send('previewPeerExport', peerExportRequest);
  }

  function disclosure(title, body, open = false) {
    const details = node('details', undefined, 'card');
    details.append(node('summary', title), body);
    details.open = open;
    return details;
  }

  function paginate(container, items, renderItem, size, noun, devices = false) {
    const content = devices ? node('ul', undefined, 'device-list') : node('div');
    const controls = node('div', undefined, 'row-actions intro');
    let start = 0;
    const previous = button('Previous ' + noun, () => { start -= size; redraw(previous); });
    const next = button('Next ' + noun, () => { start += size; redraw(next); });
    const range = node('p', undefined, 'subtle');
    range.setAttribute('role', 'status');
    controls.append(previous, next, range);
    container.replaceChildren(content, controls);
    controls.hidden = items.length <= size;

    function redraw(focus) {
      range.textContent = (start + 1).toLocaleString() + '–' + Math.min(start + size, items.length).toLocaleString() +
        ' of ' + items.length.toLocaleString();
      content.replaceChildren(...items.slice(start, start + size).map(renderItem));
      previous.disabled = start === 0;
      next.disabled = start + size >= items.length;
      if (focus && content.firstElementChild) {
        content.firstElementChild.tabIndex = -1;
        content.firstElementChild.focus();
      }
    }
    redraw();
  }

  function impactDevice({ deviceId, vendor, group, reason, lines, canOpen }) {
    const item = node('li');
    if (deviceId) item.append(canOpen
      ? button(deviceId, () => send('open', { deviceId }), 'text-button') : node('strong', deviceId));
    if (vendor || group) item.append(node('p', [platformName(vendor), group].filter(Boolean).join(' · '), 'subtle'));
    if (reason) item.append(node('p', reason, 'subtle'));
    if (canOpen && deviceId && lines?.length) item.append(sourceLines(deviceId, lines));
    return item;
  }

  function showImpactDevices(container, evidence) {
    if (!evidence.length) {
      container.replaceChildren(node('p', 'No device details available.', 'subtle'));
      return;
    }
    paginate(container, evidence, impactDevice, 12, 'devices', true);
  }

  function renderImpactRow({ entry, row, proposal }) {
    const { vendor, group, dimension, source } = entry;
    const item = node('article', undefined, 'impact-row');
    const label = state.labels[dimension] || dimension;
    const line = node('div', undefined, 'row-actions');
    line.append(node('h4', label));
    if (source) line.append(badge(exportSources[source] || source));
    item.append(line, node('p', [platformName(vendor), group].filter(Boolean).join(' · '), 'subtle'));
    if (proposal) {
      const data = node('div', undefined, 'impact-proposal');
      data.append(valuesBlock(dimension, proposal.values, true));
      if (proposal.source === 'majority') confidence(data, proposal.agreement, proposal.count, proposal.compared, proposal.devices);
      item.append(data);
    }
    const counts = node('div', undefined, 'row-actions impact-results');
    for (const [bucket, title] of Object.entries(impactBuckets)) {
      const count = entry[bucket];
      const name = count.toLocaleString() + ' ' + title.toLowerCase();
      if (!count) {
        counts.append(badge(name));
        continue;
      }
      const details = node('details');
      const summary = node('summary', name, bucket === 'matched' ? '' : 'warning');
      summary.setAttribute('aria-label', name + ' · ' + label + ' · ' + [platformName(vendor), group].filter(Boolean).join(' · '));
      const evidence = node('div');
      const key = row + ':' + bucket;
      details.append(summary, evidence);
      details.addEventListener('toggle', () => {
        if (!details.open || !details.isConnected) return;
        const pending = impactEvidence.get(key);
        if (pending?.data) {
          showImpactDevices(evidence, pending.data);
        } else {
          evidence.replaceChildren(node('p', 'Loading device evidence…', 'subtle'));
          impactEvidence.set(key, { target: evidence });
          if (!pending) send('impactEvidence', { requestId: peerExportRequest.requestId, row, bucket });
        }
      });
      counts.append(details);
    }
    const edit = button('Revise setting', () => {
      send('editImpact', { requestId: peerExportRequest.requestId, row });
      closeExport(false);
    }, 'text-button');
    edit.setAttribute('aria-label', 'Revise ' + label + ' · ' + [platformName(vendor), group].filter(Boolean).join(' · '));
    counts.append(edit);
    item.append(counts);
    return item;
  }

  function renderImpact(impact, proposals, groupingOnly) {
    const section = node('section', undefined, 'export-impact');
    section.setAttribute('aria-labelledby', 'impact-heading');
    const summary = node('div', undefined, 'impact-summary');
    const heading = node('h3', undefined, 'status-line');
    heading.id = 'impact-heading';
    const impactStatus = groupingOnly ? 'Grouping only' : { pass: 'Pass', mismatch: 'Mismatch', incomplete: 'Incomplete' }[impact.status];
    const tone = groupingOnly ? '' : impact.status === 'pass' ? 'good' : 'warning';
    heading.append(node('span', 'Policy-only CI impact'), badge(impactStatus, tone),
      badge('Exit ' + impact.exitCode));
    summary.append(heading,
      node('p', groupingOnly ? 'There are no expected settings to evaluate. ' + plural(impact.untargeted, 'untargeted device') + '.' :
        [plural(impact.devices, 'targeted device'), impact.matched.toLocaleString() + ' match',
        impact.mismatched.toLocaleString() + ' differ', impact.unassessed.toLocaleString() + ' unassessed',
        impact.untargeted.toLocaleString() + ' untargeted'].join(' · '), 'intro'),
      node('p', groupingOnly ? 'This preview excludes security rule gating.' :
        'Based on the saved captures in this review. Unassessed devices take precedence in the totals. This preview excludes security rule gating.', 'subtle'));
    section.append(summary);
    if (impact.gaps.length) {
      const gaps = node('div', undefined, 'impact-set');
      paginate(gaps, impact.gaps, impactDevice, 12, 'coverage gaps', true);
      section.append(disclosure(plural(impact.gaps.length, 'coverage gap'), gaps));
    }
    if (impact.rows.length) {
      const settings = node('div', undefined, 'impact-set');
      const list = node('div');
      const filter = node('select');
      const filters = [['all', 'All settings'], ['review', 'Differences and unassessed'], ['matched', 'Matching'], ['mismatched', 'Differences'], ['unassessed', 'Unassessed']];
      for (const [value, label] of filters) {
        const option = node('option', label);
        option.value = value;
        filter.append(option);
      }
      filter.id = 'impact-filter';
      const filterLabel = node('label', 'Show');
      filterLabel.htmlFor = filter.id;
      const tools = node('div', undefined, 'row-actions intro');
      tools.append(filterLabel, filter);
      settings.append(tools, list);
      const proposed = new Map(proposals.map(item => [JSON.stringify([item.vendor, item.group, item.dimension]), item]));
      const rows = impact.rows.map((entry, row) => {
        const { vendor, group, dimension } = entry;
        const proposal = proposed.get(JSON.stringify([vendor, group, dimension])) ??
          proposed.get(JSON.stringify([vendor, undefined, dimension]));
        return { entry, row, proposal };
      });
      filter.value = rows.some(({ entry }) => entry.mismatched || entry.unassessed) ? 'review' : 'all';
      function renderFiltered() {
        const matching = rows.filter(({ entry }) => filter.value === 'all' || (filter.value === 'review'
          ? entry.mismatched || entry.unassessed : entry[filter.value]));
        if (matching.length) paginate(list, matching, renderImpactRow, 10, 'settings');
        else list.replaceChildren(node('p', 'No settings in this view.', 'empty'));
      }
      filter.addEventListener('change', renderFiltered);
      renderFiltered();
      section.append(disclosure(model.hierarchy ? 'Review impact by setting and device' : 'Review impact by setting and group', settings, true));
    } else if (!groupingOnly) {
      section.append(node('p', proposals.length
        ? 'No eligible captures are covered by the proposed expectations.'
        : 'Grouping only. There are no expected settings to evaluate.', 'empty'));
    }
    return section;
  }

  function canSaveExport() {
    return peerExportPreview && peerExportPreview.canSave !== false &&
      (!peerExportPreview.weakCount || byId('acknowledge-weak')?.checked);
  }

  function showPeerExport(payload) {
    const preview = byId('export-preview');
    preview.replaceChildren();
    byId('export-status').textContent = payload.error || '';
    if (payload.error) {
      peerExportPreview = undefined;
      byId('confirm-export').disabled = true;
      return;
    }
    peerExportPreview = payload;
    const { rows, by, groupCount, memberCount, patternCount, omitted, weakCount, impact } = payload;
    byId('export-status').className = 'sr-only';
    const groupingOnly = state.peerMode && !rows.length && impact?.status === 'pass' && !impact.devices && !impact.gaps.length;
    const result = groupingOnly ? 'grouping only' : impact?.status;
    byId('export-status').textContent = impact ? 'Policy preview ready. Policy-only result: ' + result +
      '. Exit ' + impact.exitCode + '.' : 'Policy preview ready.';
    if (by) {
      const summary = model.hierarchy ? ['Hierarchy', plural(groupCount, 'eligible device'), plural(memberCount, 'listed device')] : [methodName(by), plural(groupCount, 'peer group'), plural(memberCount, 'inventory member'), plural(patternCount, 'hostname pattern')];
      preview.append(node('p', summary.join(' · '), 'subtle'));
    }
    if (payload.diagnostics?.length) {
      const warnings = node('div');
      paginate(warnings, payload.diagnostics, ({vendor, group, site, role, hierarchyScope, dimension, message}) => {
        const scope = [exportSources[hierarchyScope], vendor && platformName(vendor), site, role, group, state.labels[dimension]].filter(Boolean);
        return node('p', [...scope, message].join(' · '), 'intro');
      }, 10, 'warnings');
      preview.append(disclosure('Policy warnings (' + payload.diagnostics.length + ')', warnings, true));
    }
    if (impact) preview.append(renderImpact(impact, rows, groupingOnly));
    if (rows.length) {
      const settings = node('div', undefined, 'preview-settings');
      if (weakCount) {
        const note = node('p', agreementGuide, 'subtle intro');
        preview.append(note);
      }
      const priority = rows.filter(row => row.agreement === 'Weak').concat(rows.filter(row => row.agreement !== 'Weak'));
      paginate(settings, priority, ({ vendor, group, dimension, values, source, agreement, count, compared, devices, enforced }) => {
        const row = node('div', undefined, 'preview-setting');
        const title = node('div');
        title.append(node('h3', state.labels[dimension] || dimension),
          node('p', [platformName(vendor), group].filter(Boolean).join(' · '), 'subtle'));
        const provenance = node('div');
        provenance.append(badge(!by && source === 'platform' ? exportSources.expected : exportSources[source] || source));
        if (enforced) provenance.append(badge('Enforced'));
        if (source === 'majority' && compared !== undefined) confidence(provenance, agreement, count, compared, devices);
        row.append(title, valuesBlock(dimension, values, true), provenance);
        return row;
      }, 10, 'proposed settings');
      preview.append(disclosure((model.hierarchy ? 'Effective settings (' : 'Proposed expectations (') + rows.length.toLocaleString() + ')', settings, !!weakCount));
    }
    if (omitted?.length) {
      preview.append(node('p', 'Omitted settings · ' + omitted.map(dimension => state.labels[dimension] || dimension).join(', '), 'intro subtle'));
    }
    if (weakCount) {
      const label = node('label', undefined, 'acknowledge intro');
      const input = node('input');
      input.type = 'checkbox';
      input.id = 'acknowledge-weak';
      label.append(input, node('span', 'I acknowledge the ' + plural(weakCount, 'weak majority autofill') + ' in this policy.'));
      const review = byId('review-weak');
      review.hidden = false;
      review.textContent = 'Acknowledge ' + plural(weakCount, 'weak autofill');
      input.addEventListener('change', () => {
        byId('confirm-export').disabled = !canSaveExport();
        review.hidden = input.checked;
      });
      preview.append(label);
    }
    byId('confirm-export').disabled = !canSaveExport();
  }

  function currentResponse(payload, request) {
    return request && payload.requestId === request.requestId && payload.revision === state?.revision &&
      payload.expectationsRevision === state?.expectationsRevision;
  }

  byId('query').addEventListener('input', renderActiveResults);
  byId('status').addEventListener('change', renderActiveResults);
  byId('topic').addEventListener('change', () => {
    showUndeclared = false;
    if (state) render();
  });
  byId('undeclared').addEventListener('click', () => {
    showUndeclared = !showUndeclared;
    if (state) render();
  });
  byId('platform').addEventListener('change', event => {
    const vendor = event.target.value;
    // A cancelled refresh can discard the request. Keep the label paired with the displayed evidence.
    event.target.value = state.activeVendor;
    if (state.readOnly) return changeComparison(vendor);
    send('selectPlatform', { vendor });
  });
  byId('named-group').addEventListener('change', event => {
    const group = event.target.value;
    event.target.value = state.activeGroup;
    if (state.readOnly) return changeComparison(state.activeVendor, group);
    send('selectGroup', { group });
  });
  byId('expectation-scope').addEventListener('change', event => {
    const scopeMode = event.target.value;
    event.target.value = state.scopeMode || 'group';
    send('expectationScope', { scopeMode });
  });
  byId('groups').addEventListener('click', openGroups);
  byId('grouping-method').addEventListener('change', () => requestGroups());
  byId('use-suggestion').addEventListener('click', () => {
    if (groupPreview?.suggestion) previewGrouping(groupPreview.suggestion);
  });
  byId('clear-inventory').addEventListener('click', () => {
    byId('grouping-method').focus();
    requestGroups('previewGroups', hasPatternDraft, true);
  });
  byId('load-inventory').addEventListener('click', () => {
    const method = byId('grouping-method');
    if (!['inventory', 'site', 'role', 'site-role'].includes(method.value)) method.value = 'inventory';
    requestGroups('loadInventory');
  });
  byId('add-pattern').addEventListener('click', () => {
    hasPatternDraft = true;
    addPattern().querySelector('input').focus();
    requestGroups();
  });
  byId('membership-query').addEventListener('input', () => { membershipLimit = pageSize; renderMembers(); });
  byId('more-members').addEventListener('click', () => {
    const next = membershipLimit;
    membershipLimit += pageSize;
    renderMembers();
    const row = byId('membership-rows').children[next];
    if (row) {
      row.tabIndex = -1;
      row.focus();
    }
  });
  function closeGroups(cancel) {
    clearTimeout(patternTimer);
    if (cancel) send('cancelGroups');
    byId('groups-dialog').close();
    groupRequest = undefined;
    groupPreview = undefined;
  }
  byId('cancel-groups').addEventListener('click', () => closeGroups(true));
  byId('groups-dialog').addEventListener('cancel', (event) => {
    event.preventDefault();
    closeGroups(true);
  });
  byId('apply-groups').addEventListener('click', () => {
    if (!groupPreview?.canApply || !currentResponse(groupPreview, groupRequest)) return;
    send('applyGroups', { requestId: groupRequest.requestId });
    closeGroups(false);
  });
  byId('excluded-query').addEventListener('input', renderExcluded);
  byId('details-tab').addEventListener('click', () => { showingExcluded = false; render(); });
  byId('excluded-tab').addEventListener('click', () => { showingExcluded = true; render(); });
  byId('restore-layout').addEventListener('click', () => send('restoreLayout'));
  byId('layout').addEventListener('click', () => send('configureLayout'));
  byId('refresh').addEventListener('click', () => send('refresh'));
  byId('save-applied').addEventListener('click', () => send('saveApplied'));
  byId('retry-applied').addEventListener('click', () => send('retryApplied'));
  byId('remember-policy').addEventListener('click', () => send('remember'));
  byId('edit-policy').addEventListener('click', () => {
    const dimension = view === 'fleet' || state.readOnly || showingExcluded ? undefined : active;
    send('editPolicy', {dimension});
  });
  byId('import').addEventListener('click', () => send('import'));
  byId('detach').addEventListener('click', () => send('detach'));
  function openExportPreview() {
    const dialog = byId('export-dialog');
    if (dialog.open || !state?.policyFilesAvailable || byId('export').disabled) return;
    if (byId('groups-dialog').open) closeGroups(true);
    const selected = byId(state.peerMode || Object.keys(state.expected).length ? 'selected-mode' : 'merged-mode');
    selected.checked = true;
    byId('merged-mode').closest('label').hidden = !!model.hierarchy;
    byId('merged-mode').disabled = !!model.hierarchy;
    byId('selected-mode-label').textContent = model.hierarchy ? 'All five levels and device membership' : state.peerMode ? 'Current platform defaults and group overrides' : 'Current expected settings only';
    byId('merged-mode-label').textContent = state.peerMode
      ? 'Fill gaps using each peer group’s majority'
      : 'Fill settings without an expectation from this platform’s majorities';
    dialog.showModal();
    requestExportPreview();
    selected.focus();
  }

  byId('export').addEventListener('click', openExportPreview);
  byId('export-report').addEventListener('click', () => send('exportReport', { expectationsRevision: state.expectationsRevision }));
  byId('selected-mode').addEventListener('change', requestExportPreview);
  byId('merged-mode').addEventListener('change', requestExportPreview);
  byId('review-weak').addEventListener('click', () => byId('acknowledge-weak')?.focus());
  function closeExport(cancel = true) {
    const dialog = byId('export-dialog');
    if (!dialog.open) return;
    if (cancel && peerExportRequest) send('cancelExport', { requestId: peerExportRequest.requestId });
    dialog.close();
    peerExportRequest = undefined;
    peerExportPreview = undefined;
    impactEvidence.clear();
  }
  byId('cancel-export').addEventListener('click', () => closeExport());
  byId('export-dialog').addEventListener('cancel', (event) => {
    event.preventDefault();
    closeExport();
  });
  byId('confirm-export').addEventListener('click', () => {
    const mode = exportMode();
    if (!canSaveExport() || !currentResponse(peerExportPreview, peerExportRequest) || peerExportPreview.mode !== mode) return;
    send('export', { mode, requestId: peerExportRequest.requestId, acknowledgeWeak: !!byId('acknowledge-weak')?.checked });
    closeExport(false);
  });
  window.addEventListener('message', (event) => {
    const payload = event.data;
    if (!payload) return;
    if (payload.type === 'groupPreview' && byId('groups-dialog').open && currentResponse(payload, groupRequest) && payload.by === groupRequest.by) {
      showGroupPreview(payload);
      return;
    }
    if (payload.type === 'peerExport' && byId('export-dialog').open && currentResponse(payload, peerExportRequest) && payload.mode === exportMode()) {
      showPeerExport(payload);
      return;
    }
    if (payload.type === 'impactEvidence' && byId('export-dialog').open && currentResponse(payload, peerExportRequest)) {
      const key = payload.row + ':' + payload.bucket;
      const pending = impactEvidence.get(key);
      if (pending) {
        impactEvidence.set(key, { data: payload.evidence });
        if (pending.target?.isConnected) showImpactDevices(pending.target, payload.evidence);
      }
      return;
    }
    if (payload.type !== 'report' || (state && (payload.revision < state.revision ||
      (payload.revision === state.revision && payload.expectationsRevision < state.expectationsRevision)))) return;
    // Applying a new hierarchy and undoing an edit can advance the host revision
    // without changing this selection. Keep the previous report's filters.
    const newReview = model && payload.scopeChanged && payload.revision !== model.revision &&
      !payload.restoreView && !(payload.showFleet && payload.canUndoApply);
    const attachmentChanged = model && (model.policy?.name !== payload.policy?.name ||
      model.policy?.scope !== payload.policy?.scope || model.policy?.vendor !== payload.policy?.vendor ||
      model.peerFile?.name !== payload.peerFile?.name);
    if (model && (!payload.policyFilesAvailable || payload.revision !== model.revision || payload.expectationsRevision !== model.expectationsRevision)) {
      closeExport(false);
      if (byId('groups-dialog').open) closeGroups(false);
    }
    if (newReview || attachmentChanged) window.scrollTo(0, 0);
    receiveReport(payload, newReview);
    if (payload.preview) openExportPreview();
  });
  vscode.postMessage({ type: 'ready' });
</script>
</body>
</html>`;
}
