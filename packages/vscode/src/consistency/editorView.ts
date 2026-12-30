import { consistencyLabels, consistencyVendors, isConsistencyVendor } from '@sentriflow/core';
import { editorScopes, editorScopeNames } from './editorHierarchy';
import { settingsFor } from './editorTypes';
import { fieldsScript, fieldsCss } from './editorFields';
import { validationScript, validationCss } from './editorValidation';
import { resultsScript, resultsCss } from './editorResults';

export function editorHtml(nonce: string): string {
  const safeNonce = nonce.replace(/[^a-zA-Z0-9+/_=-]/g, '');
  const capabilities = Object.fromEntries(Object.keys(consistencyVendors).filter(isConsistencyVendor)
    .map(vendor => [vendor, settingsFor(vendor)]));
  const labels = JSON.stringify({ settings: consistencyLabels, vendors: consistencyVendors, capabilities });
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Consistency policy editor</title>
<style nonce="${safeNonce}">
  :root {
    color-scheme: light dark;
    --bg: var(--vscode-editor-background);
    --fg: var(--vscode-editor-foreground);
    --muted: var(--vscode-descriptionForeground);
    --border: var(--vscode-panel-border, var(--vscode-widget-border, #7778));
    --surface: var(--vscode-sideBar-background, var(--bg));
    --hover: var(--vscode-list-hoverBackground);
    --link: var(--vscode-textLink-foreground);
    --focus: var(--vscode-focusBorder);
    --warning: var(--vscode-editorWarning-foreground);
    --bad: var(--vscode-errorForeground);
    --good: var(--vscode-charts-green);
    --mono: var(--vscode-editor-font-family, monospace);
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body { margin: 0; background: var(--bg); color: var(--fg); font: 13px/1.45 var(--vscode-font-family, system-ui); overflow-wrap: anywhere; }
  main { width: min(100%, 690px); margin: auto; padding: 18px clamp(12px, 4vw, 25px) 0; }
  h1, h2, h3, p, dl, dd, pre { margin: 0; }
  h1 { margin-top: 4px; font-size: 24px; line-height: 1.15; font-weight: 650; letter-spacing: -.02em; }
  h2 { font-size: 15px; line-height: 1.3; font-weight: 650; }
  h3, label { font-size: 13px; font-weight: 600; }
  button, select, input, textarea { font: inherit; }
  button, select, input { min-height: 29px; }
  button { padding: 4px 9px; border: 1px solid var(--border); border-radius: 3px; background: var(--vscode-button-secondaryBackground, var(--surface)); color: var(--vscode-button-secondaryForeground, var(--fg)); cursor: pointer; }
  button:hover { background: var(--vscode-button-secondaryHoverBackground, var(--hover)); }
  button:disabled { opacity: .55; cursor: default; }
  button.primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border-color: transparent; }
  button.primary:hover:enabled { background: var(--vscode-button-hoverBackground); }
  button.text-button { background: transparent; color: var(--link); border-color: transparent; }
  button.text-button:hover:enabled, summary:hover { background: var(--hover); }
  select, input, textarea { border: 1px solid var(--vscode-input-border, var(--border)); border-radius: 3px; background: var(--vscode-input-background, var(--surface)); color: var(--vscode-input-foreground, var(--fg)); padding: 4px 7px; min-width: 0; max-width: 100%; }
  select, input[type=search], textarea { width: 100%; }
  textarea { display: block; min-height: 66px; resize: vertical; padding: 6px 8px; }
  [aria-invalid=true] { border-color: var(--vscode-inputValidation-errorBorder, var(--bad)); }
  :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  code, pre, textarea { font: 12px/1.5 var(--mono); }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .good { color: var(--good); color: color-mix(in srgb, var(--good) 65%, var(--fg)); }
  .warning { color: var(--warning); color: color-mix(in srgb, var(--warning) 60%, var(--fg)); }
  .error { color: var(--bad); color: color-mix(in srgb, var(--bad) 60%, var(--fg)); }
  .bar, .actions { display: flex; align-items: center; flex-wrap: wrap; gap: 5px 8px; }
  .bar { justify-content: space-between; }
  .actions { justify-content: flex-end; }
  .subtitle { margin-top: 4px; }
  .selection { margin-top: 3px; }
  .selection summary { padding: 0; }
  .selection summary span { display: inline-block; max-width: calc(100% - 1.5em); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; }
  .notice { margin: 10px 0; background: var(--surface); border-left: 3px solid var(--focus); padding: 7px 9px; }
  .notice.error { border-color: var(--bad); }
  .editor-section { margin-top: 16px; }
  .panel { margin-top: 8px; border: 1px solid var(--border); border-radius: 5px; }
  .panel-head { padding: 8px 10px; background: var(--surface); border-radius: 5px 5px 0 0; border-bottom: 1px solid var(--border); }
  .panel-body { padding: 8px 10px; }
  .fields { display: grid; gap: 9px; }
  .field { display: grid; gap: 4px; min-width: 0; }
  .target-fields { display: flex; flex-wrap: wrap; gap: 6px 8px; }
  .target-fields .field { flex: 1 1 104px; }
  #target-field { flex-grow: 2; }
  #hierarchy-picker { margin-top: 4px; }
  #hierarchy-device-picker { width: 100%; min-width: 0; padding-inline-end: 1.5em; text-overflow: ellipsis; }
  #hierarchy-device-path { overflow-wrap: anywhere; }
  #hierarchy-chooser { margin-bottom: 3px; }
  #hierarchy-layers { display: grid; gap: 4px; margin-block: 6px; }
  #hierarchy-layers li { padding: 4px 6px; border-inline-start: 2px solid var(--border); overflow-wrap: anywhere; }
  #hierarchy-layers .active-layer { border-inline-start-color: var(--focus); background: var(--surface); }
  #hierarchy-layers .layer-value { margin-inline-start: 0; }
  .scope-picker { display: flex; flex-wrap: wrap; gap: 4px; }
  .scope-picker > button { flex: 1 1 110px; overflow-wrap: anywhere; }
  .scope-picker > [aria-pressed=true] { background: var(--vscode-list-activeSelectionBackground, var(--surface)); color: var(--vscode-list-activeSelectionForeground, var(--fg)); border-color: var(--focus); font-weight: 600; }
  .fact { display: grid; gap: 2px 9px; grid-template-columns: minmax(90px, max-content) minmax(0, 1fr); align-items: start; }
  .fact dt { color: var(--muted); }
  .fact + .fact { margin-top: 3px; }
  .fact dd, .fact code { white-space: pre-wrap; }
  ul { list-style: none; padding: 0; margin: 0; }
  .variants { margin-top: 6px; }
  .variant { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 8px; padding: 5px 0; }
  .variant + .variant { border-top: 1px solid var(--border); }
  .variant > div { flex: 1 1 135px; min-width: 0; }
  .variant code { display: block; white-space: pre-wrap; }
  .empty { padding-block: 4px; }
  .filters { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0 5px; }
  .filters > label { flex: 1 1 132px; }
  .impact-row { border-top: 1px solid var(--border); padding: 5px 0 7px; }
  .impact-row:first-child { border-top: 0; }
  .device-title { display: flex; flex-wrap: wrap; gap: 1px 9px; align-items: baseline; }
  .device-title button { text-align: left; padding-inline: 0 4px; max-width: 100%; overflow-wrap: anywhere; font-weight: 650; color: var(--link); }
  .device-title button[aria-current=true] { text-decoration: underline; text-underline-offset: 3px; }
  .device-title .outcome { margin-left: auto; text-align: right; }
  .more { margin-top: 4px; }
  .footer { position: sticky; bottom: 0; z-index: 1; background: var(--bg); margin-top: 16px; padding: 8px 0 10px; border-top: 1px solid var(--border); }
  .footer p { flex: 1 1 130px; }
  html { scroll-padding-bottom: 80px; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  dialog { width: min(580px, calc(100% - 24px)); max-height: calc(100% - 24px); padding: 12px; color: var(--fg); background: var(--bg); border: 1px solid var(--border); border-radius: 6px; }
  dialog::backdrop { background: var(--vscode-widget-shadow, #0008); }
  dialog h2 { margin-bottom: 5px; }
  dialog .actions { position: sticky; bottom: -12px; margin: 10px 0 -4px; padding: 8px 0 4px; background: var(--bg); border-top: 1px solid var(--border); }
  .changes li + li { border-top: 1px solid var(--border); }
  .changes li { padding: 7px 9px; }
  .changes h3 { margin-bottom: 3px; }
  summary { padding: 5px 0; cursor: pointer; color: var(--link); }
  @media (max-width: 380px) { .target-fields .field { flex-basis: 100%; } }
  @media (max-width: 330px) { h1 { font-size: 21px; } .fact { grid-template-columns: minmax(76px, max-content) minmax(0, 1fr); } }
  ${fieldsCss}
  ${resultsCss}
  ${validationCss}
</style>
</head>
<body>
<main>
  <header>
    <div class="bar">
      <p id="policy-name" class="muted small">Consistency policy</p>
      <div class="actions">
        <button id="new" type="button" class="text-button" disabled>New policy…</button>
        <button id="hierarchy" type="button" class="text-button" disabled>New hierarchy…</button>
        <button id="open" type="button" class="text-button" disabled>Open policy…</button>
      </div>
    </div>
    <h1 id="setting">Consistency policy editor</h1>
    <p id="target" class="muted subtitle"></p>
    <p id="selection" class="selection muted small" hidden></p>
    <details id="selection-details" class="selection small" hidden>
      <summary><span id="selection-summary"></span></summary>
      <p id="selection-full" class="muted"></p>
    </details>
  </header>
  <div id="notice-bar" class="notice bar">
    <p id="notice" role="status">Loading saved captures…</p>
    <button id="reload" type="button" hidden>Reload review</button>
  </div>
  <div id="editor" hidden>
    <div id="validation" aria-live="polite" hidden></div>
    <details id="overview" class="panel">
      <summary id="overview-title">Policy overview</summary>
      <p id="overview-group" class="small muted"></p>
      <ul id="overview-list" aria-label="Requirements for the selected group"></ul>
    </details>
    <section class="editor-section" aria-labelledby="requirement-title">
      <div class="bar">
        <h2 id="requirement-title">Requirement</h2>
        <button id="undo" type="button" class="text-button" disabled>Undo</button>
      </div>
      <div class="panel">
        <dl class="panel-head">
          <div class="fact"><dt id="effective-label">Effective value</dt><dd id="effective"></dd></div>
          <div class="fact"><dt>Source</dt><dd id="source"></dd></div>
        </dl>
        <div class="panel-body fields">
          <div class="target-fields">
            <div class="field">
              <label for="setting-picker">Setting</label>
              <select id="setting-picker"></select>
            </div>
            <div class="field" id="target-field" hidden>
              <label for="target-picker">Platform and peer group</label>
              <select id="target-picker"></select>
            </div>
          </div>
          <div id="hierarchy-chooser" class="field" hidden>
            <label for="hierarchy-device-search">Find an inventory device</label>
            <input id="hierarchy-device-search" type="search" placeholder="Hostname, path, vendor, site or role">
            <label for="hierarchy-device-picker">Inventory device</label>
            <select id="hierarchy-device-picker" aria-describedby="hierarchy-device-path hierarchy-device-count"></select>
            <p id="hierarchy-device-path" class="small muted"></p>
            <p id="hierarchy-device-count" class="small muted" role="status"></p>
          </div>
          <div id="hierarchy-field" class="field" hidden>
            <h3 id="hierarchy-title">Edit scope</h3>
            <div id="hierarchy-picker" class="scope-picker" role="group" aria-labelledby="hierarchy-title" aria-describedby="hierarchy-help">
              ${editorScopes.map(scope => `<button id="hierarchy-${scope}" type="button" aria-pressed="false">${editorScopeNames[scope]}</button>`).join('')}
            </div>
            <p id="hierarchy-help" class="small muted"></p>
            <ol id="hierarchy-layers" class="small" aria-label="Requirement inheritance from Global to Device"></ol>
          </div>
          <div id="scope-field" class="field">
            <h3 id="scope-title">Edit scope</h3>
            <div class="scope-picker" role="group" aria-labelledby="scope-title" aria-describedby="scope-help">
              <button id="group" type="button" aria-pressed="false">Peer group</button>
              <button id="platform" type="button" aria-pressed="false">Platform default</button>
            </div>
          </div>
          <p id="scope-help" class="muted small"></p>
          <div class="field">
            <label for="mode">Expected setting</label>
            <select id="mode">
              <option id="unset" value="clear">Clear default</option>
              <option id="exact-mode" value="exact">Require exact set</option>
              <option value="absent">Require absence</option>
            </select>
          </div>
          <div id="special-fields" hidden></div>
          <div id="values-field" class="field" hidden>
            <label for="values" id="value-label">Expected values</label>
            <textarea id="values" rows="2" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="value-help value-error"></textarea>
            <p id="value-help" class="muted small"></p>
          </div>
          <p id="value-error" class="error small" role="alert" hidden></p>
        </div>
      </div>
    </section>
    <section class="editor-section" aria-labelledby="variants-title">
      <div class="bar">
        <h2 id="variants-title">Observed sets</h2>
        <p id="variants-count" class="muted small"></p>
      </div>
      <p id="banner-mode-hint" class="small muted" hidden>Samples use the staged comparison mode. Review changes to update them.</p>
      <ul id="variants" class="variants"></ul>
      <p id="variants-empty" class="muted small empty" hidden>No assessed sets in this scope.</p>
      <button id="more-variants" type="button" class="text-button more" hidden>Show more sets</button>
    </section>
    <section class="editor-section" aria-labelledby="impact-title">
      <h2 id="impact-title" tabindex="-1">Fleet impact</h2>
      <div class="panel">
        <div class="panel-head">
          <div class="bar small"><p id="impact-status" class="muted" role="status"></p><p id="policy-exit"></p></div>
          <table id="counts">
            <thead><tr><th scope="col">Devices</th><th scope="col" id="setting-column"></th><th scope="col">Whole policy</th></tr></thead>
            <tbody id="count-body"></tbody>
          </table>
          <div id="vty-alert" class="small" hidden></div>
          <p id="policy-gaps" class="warning small" hidden></p>
        </div>
        <div class="panel-body">
          <div id="result-scope" class="scope-picker" role="group" aria-label="Inspect devices by">
            <button type="button" id="setting-scope" aria-pressed="false">Selected setting</button>
            <button type="button" id="policy-scope" aria-pressed="true">Whole policy</button>
          </div>
          <p id="result-context" class="muted small"></p>
          <div id="delta"></div>
          <div class="filters">
            <label><span class="sr-only">Result filter</span><select id="filter">
              <option value="all">All results</option>
              <option value="newly-failing">Newly failing</option>
              <option value="resolved">Resolved</option>
              <option value="unassessed">Unassessed</option>
              <option value="no-longer-covered">No longer covered</option>
              <option value="matched">Matches</option>
              <option value="mismatched">Differs</option>
              <option value="unchecked">Unchecked</option>
              <option value="vty-missing" hidden>Missing inbound ACL</option>
              <option value="vty-undefined" hidden>Undefined ACL</option>
            </select></label>
            <label><span class="sr-only">Find a device</span><input id="search" type="search" placeholder="Find a device"></label>
          </div>
          <p id="results-count" class="muted small"></p>
          <ul id="devices"></ul>
          <button id="more-devices" type="button" class="text-button more" hidden>Show more devices</button>
        </div>
      </div>
    </section>
    <footer class="bar footer">
      <p id="draft-status" class="muted small" role="status"></p>
      <button id="review" type="button" class="primary" disabled>Review changes…</button>
    </footer>
  </div>
</main>
<dialog id="review-dialog" aria-labelledby="review-title">
  <h2 id="review-title" tabindex="-1">Review policy changes</h2>
  <p id="review-impact" class="muted"></p>
  <div id="review-validation"></div>
  <ul id="changes" class="changes panel"></ul>
  <p class="muted small subtitle">The comparison uses the in-memory review. Apply to review updates it. Save as… creates a JSON policy file.</p>
  <p id="review-notice" class="notice" role="status" hidden></p>
  <div class="actions">
    <button id="back" type="button">Back</button>
    <button id="apply" type="button">Apply to review</button>
    <button id="save" type="button" class="primary">Save as…</button>
  </div>
</dialog>
<script nonce="${safeNonce}">
  const vscode = acquireVsCodeApi();
  const labels = ${labels};
  const byId = id => document.getElementById(id);
  const setText = (id, text) => { byId(id).textContent = text; };
  const node = (tag, text, className) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
  };
  const button = (text, action) => {
    const element = node('button', text, 'text-button');
    element.type = 'button';
    element.addEventListener('click', action);
    return element;
  };
  const number = count => count.toLocaleString();
  const countOf = (count, noun, plural = noun + 's') => number(count) + ' ' + (count === 1 ? noun : plural);
  const vendorName = vendor => Object.hasOwn(labels.vendors, vendor) ? labels.vendors[vendor] : vendor;
  const settingName = setting => Object.hasOwn(labels.settings, setting) ? labels.settings[setting] : setting;
  const valueNode = (values, unset, absent) => values?.length
    ? node('code', values.map(displayValue).join(', ')) : node('span', values ? absent : unset);
  const statuses = {
    matched: ['Matches', 'good'],
    mismatched: ['Differs', 'warning'],
    unassessed: ['Unassessed', 'warning'],
    unchecked: ['Unchecked', 'muted'],
  };
  const countLabels = {
    matched: 'Match', mismatched: 'Differ', unassessed: 'Unassessed', untargeted: 'Unchecked',
  };
  const endpointHelp = {
    ntp: 'Enter one IP address or hostname per line. The entire set must match.',
    dns: 'Enter one IP address per line. The entire set must match.',
    syslog: 'Enter one destination per line. For example, 192.0.2.5 tcp 6514. The entire set must match.',
  };
  const filters = {
    all: () => true,
    'newly-failing': row => row.before !== 'mismatched' && row.after === 'mismatched',
    resolved: row => row.before === 'mismatched' && row.after === 'matched',
    unassessed: row => row.after === 'unassessed',
    matched: row => row.after === 'matched',
    mismatched: row => row.after === 'mismatched',
    unchecked: row => row.after === 'unchecked',
    'vty-missing': row => row.vtyIssues?.some(issue => issue.kind === 'missing'),
    'vty-undefined': row => row.vtyIssues?.some(issue => issue.kind === 'undefined'),
    'no-longer-covered': row => row.before !== 'unchecked' && row.after === 'unchecked',
  };
  const variantPageSize = 3;
  const devicePageSize = 8;
  const dialog = byId('review-dialog');
  const values = byId('values');
  let variantLimit = variantPageSize;
  let deviceLimit = devicePageSize;
  let state;
  let staged;
  let input;
  let preview;
  let requestId = 0;
  let awaitingPreview = false;
  let previewTimer;
  let pending;
  let afterStage;
  let actionFocus;
  let stale = false;
  let focusedDevice;
  let inputHistory = [];
  let typing = false;

  const post = (type, body) => vscode.postMessage({ type, revision: state.revision, ...body });
  const sameInput = (left, right) => ['mode','text','noticeText','hostname','noticeMode'].every(key => left[key] === right[key]);
  const dirty = () => !sameInput(input, staged);
  const focusInput = () => {
    const host = byId('special-fields');
    const target = host.querySelector('[aria-invalid="true"]') ||
      host.querySelector('input:not([disabled]),textarea,select') || host.querySelector('button') || values;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: target.getAttribute('aria-invalid') === 'true' ? 'center' : 'nearest' });
  };
  ${fieldsScript}
  ${resultsScript}
  ${validationScript}
  const blocked = () => stale || !!pending;
  const scopeNames = ${JSON.stringify(editorScopeNames)};
  const groupTarget = () => state.target.scope === 'group';
  const currentGroup = () => state.groups.find(group => group.vendor === state.target.vendor && group.group === state.target.group);
  const sameTarget = (left, right) => ['scope','group','vendor','dimension','hierarchyScope'].every(key => left[key] === right[key]);
  const globalSettings = vendor => {
    const vendors = [...new Set(state.groups.map(group => group.vendor))];
    return labels.capabilities[vendor].filter(key => vendors.every(vendor => labels.capabilities[vendor].includes(key)));
  };
  const targetFor = (candidate, scope, dimension = state.target.dimension) => {
    const choices = scope === 'global' ? globalSettings(candidate.vendor) : labels.capabilities[candidate.vendor];
    return { ...state.target, vendor: candidate.vendor, group: candidate.group, hierarchyScope: scope,
      dimension: choices.includes(dimension) ? dimension : choices[0] };
  };
  const diffNumber = (before, after) => number(before) + ' → ' + number(after);

  function notice(message, error = false) {
    const inReview = dialog.open;
    const text = inReview ? byId('review-notice') : byId('notice');
    const container = inReview ? text : byId('notice-bar');
    text.textContent = message || '';
    container.classList.toggle('error', error);
    container.hidden = !message && !stale;
  }

  function updateControls() {
    const disabled = !state || blocked();
    ['new', 'hierarchy', 'open', 'mode', 'values', 'group', 'platform', 'target-picker', 'setting-picker', 'hierarchy-device-picker', 'hierarchy-device-search'].forEach(id => {
      byId(id).disabled = disabled;
    });
    if (state?.version === 3) byId('hierarchy-picker').querySelectorAll('button').forEach(button => { button.disabled = disabled; });
    byId('special-fields').inert = disabled;
    byId('overview-list').inert = disabled;
    byId('validation').inert = disabled;
    byId('review-validation').inert = disabled;
    byId('undo').disabled = disabled || (!inputHistory.length && !state.canUndo);
    byId('review').disabled = disabled || Boolean(preview?.error) ||
      (!dirty() && !state.changes.length && !state.canSave);
    byId('reload').hidden = !stale || !state;
    byId('reload').disabled = !!pending;
    const invalid = disabled || hasErrors(state.impact);
    byId('apply').disabled = invalid || !state.changes.length;
    byId('save').disabled = invalid || !state.canSave;
    byId('back').disabled = Boolean(pending);
    byId('variants').querySelectorAll('button').forEach(element => { element.disabled = disabled; });
    byId('devices').querySelectorAll('button').forEach(element => { element.disabled = disabled; });
    const changeCount = state?.changes.length || 0;
    if (stale) setText('draft-status', 'Review data changed');
    else if (pending) setText('draft-status', 'Working…');
    else if (preview?.error) setText('draft-status', 'Fix the requirement to continue');
    else if (state && hasErrors(preview?.impact || state.impact)) setText('draft-status', 'Resolve policy errors before applying or saving');
    else if (state && dirty()) setText('draft-status', 'Review changes to stage this edit. Closing the editor discards unstaged input.');
    else if (changeCount) setText('draft-status', countOf(changeCount, 'draft change'));
    else setText('draft-status', 'No pending changes');
  }

  function renderHierarchy() {
    const hierarchy = preview?.hierarchy || state.hierarchy;
    const selected = state.target.hierarchyScope;
    const winner = hierarchy.layers.find(layer => layer.scope === hierarchy.source);
    setText('effective-label', dirty() && !preview?.hierarchy ? 'Staged effective value' : 'Effective for this device');
    byId('effective').replaceChildren(valueNode(winner?.values, 'Unchecked', 'Require absence'));
    setText('source', winner?.label || 'No requirement');
    setText('hierarchy-help', countOf(hierarchy.affected, 'inventory device') + ' affected at this level' +
      (hierarchy.overridden ? ' · ' + countOf(hierarchy.overridden, 'device') + ' with narrower overrides' : ''));
    byId('hierarchy-layers').replaceChildren(...hierarchy.layers.map(layer => {
      const item = node('li', undefined, layer.scope === selected ? 'active-layer' : '');
      const winner = layer.scope === hierarchy.source;
      item.append(node('strong', layer.label),
        node('div', winner ? 'Effective source' : layer.values !== undefined ? 'Overridden' : 'No local requirement', 'muted'),
        ...(layer.values === undefined ? [] : [valueNode(layer.values, 'Unchecked', 'Require absence')]));
      byId('hierarchy-' + layer.scope).setAttribute('aria-pressed', String(layer.scope === selected));
      return item;
    }));
  }

  function renderForm() {
    const inGroup = groupTarget();
    const usesOverride = state.override !== undefined;
    const hasPreview = preview && !preview.error;
    let platform = state.platform;
    let override = state.override;
    if (hasPreview) {
      if (inGroup) override = input.mode === 'clear' ? undefined : preview.values;
      else platform = preview.values;
    }
    const label = !inGroup && usesOverride ? 'Effective for this group' : 'Effective value';
    setText('effective-label', dirty() && !hasPreview ? 'Staged value' : label);
    byId('effective').replaceChildren(valueNode(override ?? platform, 'Unchecked', 'Require absence'));
    const source = override !== undefined ? 'Peer group override' : platform !== undefined ? 'Platform default' : 'No requirement';
    setText('source', source);
    byId('scope-field').hidden = state.version !== 2;
    byId('scope-help').hidden = state.version === 3;
    byId('group').setAttribute('aria-pressed', String(inGroup));
    byId('platform').setAttribute('aria-pressed', String(!inGroup));
    const affected = countOf(state.affected, 'device');
    if (inGroup) setText('scope-help', 'Applies to ' + affected + ' in this group. An override replaces the entire default set.');
    else if (state.version === 2) {
      setText('scope-help', 'This default applies to ' + affected + ' without a group override.');
    } else setText('scope-help', 'The platform requirement applies to ' + affected + '.');
    if (state.hierarchy) {
      renderHierarchy();
      setText('unset', state.target.hierarchyScope === 'global' ? 'Clear global requirement' : 'Inherit requirement');
    } else setText('unset', inGroup ? 'Inherit default' : 'Clear default');
    setText('exact-mode', ['loginBanner','motdBanner','execBanner'].includes(state.target.dimension) ? 'Require banner' : 'Require exact set');
    byId('mode').value = input.mode;
    const special = renderFields();
    byId('banner-mode-hint').hidden = !input.noticeText || !dirty();
    byId('special-fields').hidden = !special || input.mode !== 'exact';
    byId('values-field').hidden = special || input.mode !== 'exact';
    if (!special && values.value !== input.text) values.value = input.text;
    if (special) values.value = '';
    const units = { ntp: 'server', dns: 'server', syslog: 'destination' };
    const unit = units[state.target.dimension];
    setText('value-label', unit ? 'Expected ' + unit + 's' : 'Expected values');
    setText('value-help', endpointHelp[state.target.dimension] || '');
    const error = special ? fieldError(byId('special-fields'), preview?.error) : preview?.error;
    values.setAttribute('aria-invalid', String(!special && Boolean(error)));
    byId('value-error').hidden = !error;
    setText('value-error', error || '');
  }

  function renderVariants(focusIndex) {
    const group = currentGroup();
    const where = state.version === 2 && state.grouping !== 'platform' ? state.target.group : group?.label;
    setText('variants-title', state.hierarchy ? 'Observed on this device' : where ? 'Observed in ' + where : 'Observed sets');
    const assessed = state.variants.reduce((total, variant) => total + variant.count, 0);
    const count = countOf(assessed, 'assessed capture');
    setText('variants-count', state.unassessed ? count + ' · ' + number(state.unassessed) + ' unassessed' : count);
    const list = byId('variants');
    const active = document.activeElement?.dataset.variant;
    list.replaceChildren();
    state.variants.slice(0, variantLimit).forEach((variant, index) => {
      const row = node('li', undefined, 'variant');
      const info = node('div');
      const usage = number(variant.count) + ' of ' + number(assessed) + (variant.majority ? ' · majority' : '');
      info.append(valueNode(variant.values, '', 'No values observed'), node('p', usage, 'muted small'));
      row.append(info);
      if (variant.values.length) {
        const use = button('Use observed set', () => changeInput({ mode: 'exact', text: variant.values.join('\\n') }));
        use.setAttribute('aria-label', 'Use observed set ' + variant.values.join(', '));
        use.dataset.variant = String(index);
        use.disabled = blocked();
        if (isFingerprint(variant.values[0])) {
          row.append(button('View sample', () => post('notice', { index })));
          use.textContent = 'Use this banner';
          use.setAttribute('aria-label', 'Use ' + displayValue(variant.values[0]));
        }
        row.append(use);
      }
      list.append(row);
    });
    byId('variants-empty').hidden = state.variants.length !== 0;
    byId('more-variants').hidden = state.variants.length <= variantLimit;
    const toFocus = String(focusIndex ?? active ?? '');
    [...list.querySelectorAll('button')].find(element => element.dataset.variant === toFocus)?.focus({ preventScroll: focusIndex === undefined });
    if (focusIndex !== undefined && document.activeElement === byId('more-variants') && byId('more-variants').hidden) {
      byId('impact-title').focus({ preventScroll: true });
    }
  }

  function fact(label, value) {
    const element = node('div', undefined, 'fact');
    const description = node('dd');
    description.append(value);
    element.append(node('dt', label), description);
    return element;
  }

  function renderDevices(impact, focusIndex) {
    const query = byId('search').value.trim().toLowerCase();
    const filter = filters[byId('filter').value];
    const list = byId('devices');
    const active = document.activeElement?.dataset.device;
    const rows = visibleRows(impact).filter(row => filter(comparisonSide === 'before' ? {...row,after:row.before} : row) && (!query || [row.deviceId, row.hostname, vendorName(row.vendor), row.group, row.reason]
      .some(value => value?.toLowerCase().includes(query))));
    list.replaceChildren();
    rows.slice(0, deviceLimit).forEach(row => {
      const item = node('li', undefined, 'impact-row');
      const head = node('div', undefined, 'device-title');
      const link = button(row.hostname || row.deviceId, () => {
        focusedDevice = row.deviceId;
        for (const sibling of list.querySelectorAll('button')) {
          sibling.setAttribute('aria-current', String(sibling.dataset.device === focusedDevice));
        }
        post('open', { deviceId: row.deviceId, line: row.lines[0] });
      });
      const where = row.lines.length ? ' at line ' + row.lines[0] : '';
      link.title = 'Open ' + row.deviceId + where;
      link.setAttribute('aria-label', 'Open ' + (row.hostname || row.deviceId) + where);
      link.setAttribute('aria-current', String(focusedDevice === row.deviceId));
      link.dataset.device = row.deviceId;
      link.disabled = blocked();
      const [label, style] = statuses[row.after];
      const result = node('span', undefined, 'small outcome');
      if (row.before !== row.after) result.append(node('span', statuses[row.before][0] + ' → ', 'muted'));
      result.append(node('strong', label, style));
      head.append(link, result);
      const context = node('p', [row.hostname && row.hostname !== row.deviceId ? row.deviceId : '', vendorName(row.vendor), row.group].filter(Boolean).join(' · '), 'muted small');
      const data = node('dl', undefined, 'small');
      const supported = labels.capabilities[row.vendor]?.includes(state.target.dimension);
      const observed = valueNode(row.observed, supported ? 'Unassessed' : 'Unsupported', 'No values observed');
      data.append(fact('Observed', observed), fact(comparisonSide === 'before' ? 'Original requirement' : 'Draft expects', valueNode(row.expected, 'Unchecked', 'Require absence')));
      item.append(head, context);
      if (supported) item.append(data);
      if (row.issueSetting || row.reason) {
        item.append(node('p', [row.issueSetting, row.reason].filter(Boolean).join(' · '), 'muted small'));
      }
      for (const issue of row.vtyIssues || []) {
        const evidence = button(issue.reason, () => post('open', { deviceId: row.deviceId, line: issue.lines[0] }));
        evidence.classList.add('acl-link');
        item.append(evidence);
      }
      list.append(item);
    });
    const visible = Math.min(rows.length, deviceLimit);
    const count = rows.length ? 'Showing ' + number(visible) + ' of ' + countOf(rows.length, 'device') : 'No devices match this filter.';
    setText('results-count', count);
    byId('more-devices').hidden = rows.length <= deviceLimit;
    const toFocus = focusIndex === undefined ? active : rows[focusIndex]?.deviceId;
    const focus = toFocus && [...list.querySelectorAll('button[data-device]')].find(element => element.dataset.device === toFocus);
    if (focus) focus.focus({ preventScroll: focusIndex === undefined });
    if (focusIndex !== undefined && !focus && byId('more-devices').hidden) byId('filter').focus();
  }

  function renderImpact(focusIndex) {
    const impact = preview?.impact || state.impact;
    const { before, after } = impact;
    const status = preview?.error ? 'Before → staged draft' : awaitingPreview ? 'Updating preview…' : 'Before → draft';
    setText('impact-status', status);
    renderValidation(impact);
    setText('policy-exit', hasErrors(impact) ? 'Invalid policy · Exit 2' : 'Policy exit ' + diffNumber(before.exitCode, after.exitCode));
    byId('policy-exit').className = hasErrors(impact) ? 'error' : after.exitCode === 0 ? 'good' : 'warning';
    byId('policy-gaps').hidden = !before.gaps && !after.gaps;
    setText('policy-gaps', 'Policy gaps ' + diffNumber(before.gaps, after.gaps));
    renderResults(impact);
    renderDevices(impact, focusIndex);
  }

  function renderDevicePicker() {
    const search = byId('hierarchy-device-search').value.trim().toLowerCase();
    const selected = currentGroup();
    const choices = state.groups.filter(candidate => [candidate.label, candidate.hostname].some(value => value?.toLowerCase().includes(search)));
    const pinned = !choices.includes(selected);
    const display = pinned ? [selected, ...choices] : choices;
    byId('hierarchy-device-picker').replaceChildren(...display.map(candidate => {
      const name = candidate.hostname || candidate.group.split('/').at(-1);
      const option = node('option', [pinned && candidate === selected ? 'Current (outside results)' : '', name, candidate.group].filter(Boolean).join(' · ') +
        (candidate.count ? '' : ' · No eligible capture'));
      option.value = candidate.group;
      option.selected = candidate === selected;
      return option;
    }));
    setText('hierarchy-device-path', selected.group);
    setText('hierarchy-device-count', number(choices.length) + ' of ' + countOf(state.groups.length, 'device') +
      (pinned ? ' · Current selection kept separately' : ''));
  }

  function renderState() {
    const group = currentGroup();
    const name = state.file || 'Policy draft';
    setText('policy-name', name + ' · v' + state.version);
    byId('hierarchy').hidden = state.version === 3;
    byId('policy-name').title = [name, state.selection, state.grouping].filter(Boolean).join(' · ');
    setText('setting', settingName(state.target.dimension));
    setText('target', group?.label || vendorName(state.target.vendor));
    const selection = 'Selection · ' + state.selection;
    const expandable = selection.length > 64;
    byId('selection').hidden = expandable || !state.selection;
    byId('selection-details').hidden = !expandable;
    setText('selection', selection);
    setText('selection-summary', selection);
    setText('selection-full', state.selection);
    const short = {ntp:'NTP',dns:'DNS',syslog:'Syslog'};
    byId('setting-picker').replaceChildren(...(state.hierarchy?.settings || labels.capabilities[state.target.vendor]).map(key => {
      const option = node('option', short[key] || settingName(key));
      option.value = key;
      option.selected = key === state.target.dimension;
      return option;
    }));
    byId('hierarchy-field').hidden = !state.hierarchy;
    byId('hierarchy-chooser').hidden = !state.hierarchy;
    if (state.hierarchy) renderDevicePicker();
    byId('target-field').hidden = state.version !== 2 || state.groups.length < 2;
    const picker = byId('target-picker');
    picker.replaceChildren(...(state.version === 3 ? [] : state.groups).map((candidate, index) => {
      const option = node('option', candidate.label);
      option.value = String(index);
      option.selected = candidate === group;
      return option;
    }));
    byId('editor').hidden = false;
    renderForm();
    renderVariants();
    renderImpact();
    updateControls();
  }

  function openReview() {
    const { before, after, rows } = state.impact;
    const newFailures = rows.filter(filters['newly-failing']).length;
    const resolved = rows.filter(filters.resolved).length;
    const noLongerCovered = rows.filter(filters['no-longer-covered']).length;
    const settingImpact = [number(newFailures) + ' newly failing', number(resolved) + ' resolved',
      number(noLongerCovered) + ' no longer covered'];
    const gaps = before.gaps || after.gaps ? ' · Policy gaps ' + diffNumber(before.gaps, after.gaps) : '';
    renderValidation(state.impact, true);
    const exit = hasErrors(state.impact) ? 'Invalid policy · Exit 2' : 'Policy exit ' + diffNumber(before.exitCode, after.exitCode);
    setText('review-impact', 'Whole policy · ' + settingImpact.join(' · ') + '. ' + exit + gaps + '.');
    const changes = state.changes.map(change => {
      const item = node('li');
      const group = state.groups.find(candidate => candidate.vendor === change.vendor && candidate.group === change.group);
      const place = change.hierarchyLabel || (change.group === undefined ? vendorName(change.vendor) + ' · Platform default' : group?.label || change.group);
      const inheritedLabel = change.inheritedScope ? 'Inherit from ' + scopeNames[change.inheritedScope] : 'Inherit default';
      const label = change.hierarchyLabel && !change.inherited ? 'No local requirement' :
        change.group === undefined && !change.hierarchyLabel ? 'Unchecked' : inheritedLabel + ' · ' +
        (change.inherited?.length ? change.inherited.map(displayValue).join(', ') : change.inherited ? 'Require absence' : 'Unchecked');
      const details = node('dl');
      details.append(fact('Before', valueNode(change.before, label, 'Require absence')),
        fact('Draft', valueNode(change.after, label, 'Require absence')));
      item.append(node('h3', settingName(change.dimension)), node('p', place, 'muted small'), details);
      return item;
    });
    if (!changes.length) changes.push(node('li', 'The draft has the same requirements as the current review.'));
    byId('changes').replaceChildren(...changes);
    byId('review-notice').hidden = true;
    dialog.showModal();
    byId('review-title').focus();
  }

  function clearPreviewTimer() {
    clearTimeout(previewTimer);
    previewTimer = undefined;
  }

  function sendPreview() {
    clearPreviewTimer();
    if (!stale && pending !== 'stage' && awaitingPreview) post('preview', { input, requestId });
  }

  function replaceInput(next, fromTyping = false) {
    const previousDirty = dirty();
    input = next;
    if (previousDirty !== dirty()) post('dirty', { dirty: dirty() });
    preview = undefined;
    awaitingPreview = dirty();
    requestId++;
    clearPreviewTimer();
    if (awaitingPreview) {
      if (fromTyping) previewTimer = setTimeout(sendPreview, 150);
      else sendPreview();
    }
    renderForm();
    renderImpact();
    updateControls();
  }

  function changeInput(next, fromTyping = false) {
    if (blocked() || (sameInput(input, next))) return;
    if (!fromTyping || !typing) {
      inputHistory.push(input);
      if (inputHistory.length > 30) inputHistory.shift();
    }
    typing = fromTyping;
    replaceInput(next, fromTyping);
  }

  function action(type, body) {
    if (pending || (stale && type !== 'reload')) return;
    notice('');
    actionFocus = document.activeElement;
    if (type === 'new' || type === 'import' || type === 'hierarchy' || type === 'reload') clearPreviewTimer();
    pending = type;
    updateControls();
    post(type, body);
  }

  function finishAction() {
    const control = actionFocus;
    pending = afterStage = actionFocus = undefined;
    return () => {
      if (control?.getClientRects().length && !control.disabled) control.focus({ preventScroll: true });
      else if (control && document.activeElement === document.body && byId('setting-picker').getClientRects().length) byId('setting-picker').focus();
    };
  }

  function stageThen(next) {
    if (!dirty()) return next();
    if (preview?.error) return focusInput();
    clearPreviewTimer();
    afterStage = next;
    action('stage', { input, requestId: ++requestId });
  }

  function switchTarget(target) {
    if (sameTarget(target, state.target)) return;
    stageThen(() => action('target', { target }));
  }

  byId('hierarchy-device-search').addEventListener('input', renderDevicePicker);
  byId('hierarchy-device-picker').addEventListener('change', event => {
    const candidate = state.groups.find(candidate => candidate.group === event.target.value);
    event.target.value = state.target.group;
    if (candidate) switchTarget(targetFor(candidate, state.target.hierarchyScope));
  });
  for (const scope of Object.keys(scopeNames)) {
    byId('hierarchy-' + scope).addEventListener('click', () => switchTarget(targetFor(currentGroup(), scope)));
  }
  byId('group').addEventListener('click', () => switchTarget({ ...state.target, scope: 'group' }));
  byId('platform').addEventListener('click', () => switchTarget({ ...state.target, scope: 'platform' }));
  byId('target-picker').addEventListener('change', event => {
    const candidate = state.groups[Number(event.target.value)];
    event.target.selectedIndex = state.groups.indexOf(currentGroup());
    if (candidate) {
      const choices = labels.capabilities[candidate.vendor];
      const dimension = choices.includes(state.target.dimension) ? state.target.dimension : choices[0];
      switchTarget({ ...state.target, vendor: candidate.vendor, group: candidate.group, dimension });
    }
  });
  byId('setting-picker').addEventListener('change', event => {
    const dimension = event.target.value;
    event.target.value = state.target.dimension;
    switchTarget({ ...state.target, dimension });
  });
  byId('mode').addEventListener('change', event => {
    const mode = event.target.value;
    const basis = state.hierarchy ? state.hierarchy.declared ?? state.hierarchy.inherited
      : groupTarget() ? state.override ?? state.platform : state.platform;
    changeInput({ mode, text: mode === 'exact' ? (basis || []).join('\\n') : '' });
    if (mode === 'exact') focusInput();
  });
  values.addEventListener('input', () => changeInput({ mode: 'exact', text: values.value }, true));
  values.addEventListener('blur', () => {
    typing = false;
    if (previewTimer !== undefined) sendPreview();
  });
  byId('undo').addEventListener('click', () => {
    const previous = inputHistory.pop();
    if (previous) {
      typing = false;
      replaceInput(previous);
    } else action('undo');
  });
  byId('more-variants').addEventListener('click', () => {
    const start = variantLimit;
    variantLimit += variantPageSize;
    const focusIndex = state.variants.findIndex((variant, index) => index >= start && index < variantLimit && variant.values.length);
    renderVariants(focusIndex);
  });
  byId('more-devices').addEventListener('click', () => {
    const start = deviceLimit;
    deviceLimit += devicePageSize;
    renderImpact(start);
  });
  const filterDevices = () => {
    deviceLimit = devicePageSize;
    renderImpact();
  };
  byId('filter').addEventListener('change', filterDevices);
  byId('search').addEventListener('input', filterDevices);
  byId('review').addEventListener('click', () => stageThen(openReview));
  byId('hierarchy').addEventListener('click', () => action('hierarchy'));
  byId('new').addEventListener('click', () => action('new'));
  byId('open').addEventListener('click', () => action('import'));
  byId('reload').addEventListener('click', () => action('reload'));
  byId('apply').addEventListener('click', () => { if (dialog.open) action('apply'); });
  byId('save').addEventListener('click', () => { if (dialog.open) action('save'); });
  byId('back').addEventListener('click', () => dialog.close());
  dialog.addEventListener('cancel', event => { if (pending) event.preventDefault(); });
  dialog.addEventListener('close', () => {
    if (!byId('review').disabled) byId('review').focus();
  });

  window.addEventListener('message', ({data: message}) => {
    if (!message || typeof message.type !== 'string') return;
    if (message.type === 'state') {
      if (state && message.revision < state.revision) return;
      if (dialog.open) dialog.close();
      const wasAction = pending;
      const next = pending === 'stage' && afterStage;
      if (!state || !sameTarget(state.target, message.target)) {
        variantLimit = variantPageSize;
        deviceLimit = devicePageSize;
        comparisonSide = 'after';
        byId('filter').value = 'all';
        byId('search').value = '';
      }
      const restoreFocus = finishAction();
      clearPreviewTimer();
      stale = false;
      if (!state || state.version !== message.version || ['hierarchy','import','reload'].includes(wasAction)) {
        byId('hierarchy-device-search').value = '';
      }
      const enteringHierarchy = state && state.version !== 3 && message.version === 3;
      const changeDevice = message.version === 3 && (!state || state.target.group !== message.target.group);
      state = message;
      focusedDevice = message.focusDevice ?? (changeDevice ? undefined : focusedDevice);
      const current = state.hierarchy ? state.hierarchy.declared : groupTarget() ? state.override : state.platform;
      staged = current === undefined ? { mode: 'clear', text: '' } : current.length
        ? { mode: 'exact', text: current.join('\\n') } : { mode: 'absent', text: '' };
      input = staged;
      inputHistory = [];
      typing = awaitingPreview = false;
      preview = undefined;
      notice('');
      renderState();
      if (enteringHierarchy || wasAction === 'hierarchy' || wasAction === 'reload') byId('setting-picker').focus({ preventScroll: true });
      else restoreFocus();
      if (next) next();
    } else if (message.type === 'preview') {
      if (pending === 'stage' || !state || stale || message.revision !== state.revision || message.requestId !== requestId) return;
      preview = message;
      awaitingPreview = false;
      renderForm();
      renderImpact();
      updateControls();
    } else if (message.type === 'stale' || message.type === 'error' || message.type === 'info') {
      const wasPending = pending;
      const stageError = wasPending === 'stage' && message.type === 'error';
      const restoreFocus = finishAction();
      if (message.type === 'stale') {
        clearPreviewTimer();
        stale = true;
        if (dialog.open) dialog.close();
      }
      if (stageError) {
        preview = { error: message.message };
        awaitingPreview = false;
        renderForm();
        renderImpact();
        notice('');
      } else notice(message.message, message.type !== 'info');
      updateControls();
      if (stageError && input.mode === 'exact') focusInput();
      else restoreFocus();
      if ((wasPending === 'new' || wasPending === 'import' || wasPending === 'hierarchy') && !stale && awaitingPreview) sendPreview();
    }
  });
  vscode.postMessage({ type: 'ready' });
</script>
</body>
</html>`;
}
