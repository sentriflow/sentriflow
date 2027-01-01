import { consistencyLabels, consistencyVendors, isConsistencyVendor } from '@sentriflow/core';
import { persistenceScript } from './policyStatusView';
import { noticeCss, noticeScript } from './editorNoticeView';
import { inspectorHtml, inspectorStyles, inspectorScript } from './editorInspector';
import { inheritanceScript } from './editorInheritance';
import { editorScopeNames } from './editorHierarchy';
import { scopePickerHtml, scopePickerScript } from './editorScopePicker';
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
  #persistence { margin-top: 10px; padding: 7px 9px; background: var(--surface); border-left: 3px solid var(--good); }
  #persistence.unsaved { border-color: var(--warning); }
  #draft-paths { margin-top: 6px; }
  #draft-paths ul { margin-top: 4px; }
  #review-notice { scroll-margin-bottom: 100px; }
  #review-dialog .actions { gap: 6px; }
  @media (max-width: 480px) {
    #review-dialog .actions { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); }
    #review-dialog .actions button { overflow-wrap: anywhere; }
  }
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
  #hierarchy-path-picker, #hierarchy-device-picker { width: 100%; min-width: 0; padding-inline-end: 1.5em; text-overflow: ellipsis; }
  #hierarchy-context, #hierarchy-device-path { overflow-wrap: anywhere; }
  #hierarchy-chooser { margin-bottom: 3px; }
  .device-search { display: flex; align-items: center; gap: 6px; }
  .device-search input { flex: 1; }
  #hierarchy-picker > button { flex: 1 1 65px; }
  #hierarchy-help { border-inline-start: 2px solid var(--focus); padding-inline-start: 8px; }
  #draft-coverage { margin-top: 10px; }
  #draft-coverage p { flex: 1 1 160px; }
  #review-evidence { margin-top: 8px; }
  #review-evidence li { padding: 3px 0; }
  #hierarchy-layers { padding-inline-start: 18px; }
  #hierarchy-inheritance { padding: 0 10px; }
  #effective-info { border-radius: 0; border-block: 1px solid var(--border); }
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
  ${noticeCss}
  ${resultsCss}
  ${inspectorStyles}
  #enforce-setting { display: flex; gap: 6px; align-items: center; }
  #enforce { margin: 0; min-height: auto; accent-color: var(--focus); }
  #precedence-field { margin-bottom: 6px; }
  #enforce-field { border-top: 1px solid var(--border); padding-top: 9px; }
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
    <div id="persistence" class="bar" hidden>
      <div role="status">
        <strong id="file-state"></strong>
        <p id="file-detail" class="small muted"></p>
      </div>
      <button id="remember" type="button" hidden>Remember for this selection…</button>
      <button id="retry" type="button" hidden>Retry apply</button>
    </div>
    <details id="draft-paths" class="panel panel-body" hidden>
      <summary id="draft-paths-summary"></summary>
      <ul id="draft-path-list" class="small"></ul>
    </details>
    <div id="draft-coverage" class="bar panel panel-body">
      <p id="draft-summary" role="status"></p>
      <button id="discard-hierarchy" type="button" class="text-button" hidden>Discard hierarchy…</button>
      <button id="inspect-coverage" type="button" class="text-button">Review coverage</button>
    </div>
    <div id="validation" aria-live="polite" hidden></div>
    <details id="overview" class="panel">
      <summary id="overview-title">Policy overview</summary>
      <p id="overview-group" class="small muted"></p>
      ${inspectorHtml}
      <ul id="overview-list" aria-label="Requirements for the selected group"></ul>
    </details>
    <section class="editor-section" aria-labelledby="requirement-title">
      <div class="bar">
        <h2 id="requirement-title">Requirement</h2>
        <button id="undo" type="button" class="text-button" disabled>Undo</button>
      </div>
      <div class="panel">
        <div class="panel-body fields">
          <div class="field" id="precedence-field" hidden>
            <label for="precedence">Policy precedence</label>
            <select id="precedence" aria-describedby="order-help">
              <option value="role-wins">Role overrides Site (default)</option>
              <option value="site-wins">Site overrides Role</option>
            </select>
            <p id="order-help" class="small muted"></p>
          </div>
          ${scopePickerHtml}
          <div class="target-fields" id="target-fields">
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
          <div id="scope-field" class="field">
            <h3 id="scope-title">Edit scope</h3>
            <div class="scope-picker" role="group" aria-labelledby="scope-title" aria-describedby="scope-help">
              <button id="group" type="button" aria-pressed="false">Peer group</button>
              <button id="platform" type="button" aria-pressed="false">Platform default</button>
            </div>
          </div>
          <p id="scope-help" class="muted small"></p>
        </div>
        <dl class="panel-head" id="effective-info">
          <div class="fact"><dt id="effective-label">Effective value</dt><dd id="effective"></dd></div>
          <div class="fact"><dt>Source</dt><dd id="source"></dd></div>
          <div class="fact" id="preview-fact" hidden><dt>Device preview</dt><dd id="preview-result"></dd></div>
        </dl>
        <div id="override-help" class="panel-body small" hidden>
          <p id="override-note" class="warning" role="status"></p>
          <button type="button" id="inherit-below" class="text-button" aria-describedby="override-note">Review narrower overrides…</button>
        </div>
        <details id="hierarchy-inheritance" hidden>
          <summary>How this requirement is inherited</summary>
          <p class="small muted">Later requirements replace earlier values. The first enforced requirement wins even if a later rule is also enforced.</p>
          <ol id="hierarchy-layers" class="small" aria-label="Requirement inheritance from Global to Device"></ol>
        </details>
        <div class="panel-body fields" id="requirement-fields">
          <div class="field">
            <div class="bar">
              <label for="mode">Expected setting</label>
              <button id="remove-requirement" type="button" class="text-button" aria-describedby="mode-help" hidden>Remove override</button>
            </div>
            <select id="mode" aria-describedby="mode-help">
              <option id="unset" value="clear">Clear default</option>
              <option id="exact-mode" value="exact">Require exact set</option>
              <option value="absent">Require absence</option>
            </select>
          </div>
          <p id="mode-help" class="small muted" hidden></p>
          <div class="field" id="notice-picker" hidden></div>
          <div id="special-fields" hidden></div>
          <div id="values-field" class="field" hidden>
            <label for="values" id="value-label">Expected values</label>
            <textarea id="values" rows="2" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="value-help value-error"></textarea>
            <p id="value-help" class="muted small"></p>
          </div>
          <div class="field" id="enforce-field" hidden>
            <label id="enforce-setting"><input type="checkbox" id="enforce" aria-describedby="enforce-help"> Enforce this setting</label>
            <p id="enforce-help" class="muted small">Keep this requirement in effect at later levels. Their saved overrides return when you turn enforcement off.</p>
          </div>
          <p id="notice-load-error" class="error small" role="alert" hidden></p>
          <p id="value-error" class="error small" role="alert" hidden></p>
        </div>
      </div>
    </section>
    <section class="editor-section" id="observed-section" aria-labelledby="variants-title">
      <div class="bar">
        <h2 id="variants-title">Observed sets</h2>
        <p id="variants-count" class="muted small"></p>
      </div>
      <div class="field" id="notice-comparison" hidden></div>
      <p id="banner-mode-hint" class="small muted" hidden>Samples and comparisons use the staged policy. Review changes to update them.</p>
      <ul id="variants" class="variants"></ul>
      <p id="variants-empty" class="muted small empty" hidden>No assessed sets in this scope.</p>
      <button id="more-variants" type="button" class="text-button more" hidden>Show more sets</button>
    </section>
    <section class="editor-section" aria-labelledby="impact-title">
      <h2 id="impact-title" tabindex="-1">Fleet impact</h2>
      <div class="panel">
        <div class="panel-head">
          <div class="bar small"><p id="impact-status" class="muted" role="status"></p><p id="policy-exit"></p></div>
          <p id="impact-rule" class="small" hidden></p>
          <table id="counts">
            <thead><tr><th scope="col">Devices</th><th scope="col" id="setting-column"></th><th scope="col">Whole policy</th></tr></thead>
            <tbody id="count-body"></tbody>
          </table>
          <div id="impact-change" class="small"></div>
          <p id="unchecked-hint" class="small muted" hidden>Unchecked means no requirement applies in that column.</p>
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
              <option value="requirement-changed">Requirement changed</option>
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
  <p id="review-targets" class="small warning"></p>
  <ul id="changes" class="changes panel"></ul>
  <p id="review-coverage" class="subtitle"></p>
  <ul id="review-evidence"></ul>
  <p id="review-impact" class="muted small"></p>
  <div id="review-validation"></div>
  <p class="muted small subtitle">Save &amp; apply writes a JSON file and uses it in this review. Applying only keeps changes in memory. A copy leaves this review unchanged. Device configurations stay untouched.</p>
  <p id="review-notice" class="notice" role="status" hidden></p>
  <div class="actions">
    <button id="back" type="button">Back</button>
    <button id="copy" type="button">Save a copy…</button>
    <button id="apply" type="button">Apply to review only</button>
    <button id="save" type="button" class="primary">Save &amp; apply…</button>
    <button id="retry-dialog" type="button" class="primary" hidden>Retry apply</button>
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
  const valueNode = (values, unset, absent, templates) => values?.length
    ? node(isFingerprint(values[0]) ? 'span' : 'code', values.map(value => displayValue(value, templates)).join(', ')) : node('span', values ? absent : unset);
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
    'requirement-changed': row => row.requirementChanged,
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
  const sameInput = (left, right) => ['mode','text','noticeText','hostname','noticeMode','templateName','storeText','enforced'].every(key => left[key] === right[key]);
  const dirty = () => !sameInput(input, staged);
  const focusInput = () => {
    const host = byId('special-fields');
    const target = host.querySelector('[aria-invalid="true"]') ||
      host.querySelector('input:not([disabled]),textarea,select') || host.querySelector('button') || values;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: target.getAttribute('aria-invalid') === 'true' ? 'center' : 'nearest' });
  };
  ${noticeScript}
  ${fieldsScript}
  ${inspectorScript}
  ${resultsScript}
  ${validationScript}
  const blocked = () => stale || !!pending;
  const scopeNames = ${JSON.stringify(editorScopeNames)};
  const groupTarget = () => state.target.scope === 'group';
  const currentGroup = () => state.groups.find(group => group.vendor === state.target.vendor && group.group === state.target.group);
  const sameTarget = (left, right) => ['scope','group','vendor','dimension','hierarchyScope'].every(key => left[key] === right[key]);
  ${scopePickerScript}
  ${persistenceScript}
  let retryMessage = '';
  function renderPersistence(editing) {
    const value = state.persistence || {};
    const status = policyStatus(value, editing);
    const hasRetry = !!retryMessage;
    const show = !!(status.summary || status.detail || hasRetry);
    byId('persistence').hidden = !show;
    byId('persistence').classList.toggle('unsaved', !!value.unsaved || hasRetry);
    setText('file-state', status.summary);
    setText('file-detail', retryMessage || status.detail);
    byId('remember').hidden = !status.remember || hasRetry;
    byId('remember').disabled = blocked();
    byId('retry').hidden = !hasRetry;
    byId('retry').disabled = blocked();
    byId('retry-dialog').hidden = !hasRetry;
    byId('retry-dialog').disabled = blocked();
    byId('save').hidden = hasRetry;
    return status;
  }

  function renderDraftPaths() {
    const hierarchy = state.version === 3 && state.changes.length > 0;
    const {outside, broad} = draftScopeSummary(state.changes, selectedSite);
    const extra = (outside ? ' · ' + number(outside) + ' outside ' + pathLabel(selectedSite, 'site') : '') +
      (broad ? ' · ' + number(broad) + ' at platform or policy level' : '');
    const summary = countOf(state.changes.length, 'change') + ' in this draft' + extra;
    byId('draft-paths').hidden = !hierarchy;
    setText('draft-paths-summary', summary);
    byId('draft-paths-summary').classList.toggle('warning', !!extra);
    byId('draft-path-list').replaceChildren(...state.changes.map(change =>
      node('li', (change.hierarchyLabel || 'Whole policy') + ' · ' + settingName(change.dimension))));
    setText('review-targets', hierarchy ? summary + '. All listed changes will be included.' : '');
  }

  const diffNumber = (before, after) => before === after ? number(after) : number(before) + ' → ' + number(after);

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
    ['new', 'hierarchy', 'open', 'mode', 'values', 'group', 'platform', 'target-picker', 'setting-picker', 'hierarchy-device-picker', 'hierarchy-device-search', 'hierarchy-path-picker', 'hierarchy-path-search', 'hierarchy-setting-picker', 'hierarchy-change-site', 'hierarchy-all-sites'].forEach(id => {
      byId(id).disabled = disabled;
    });
    if (state?.version === 3) byId('hierarchy-picker').querySelectorAll('button').forEach(button => { button.disabled = disabled; });
    byId('hierarchy-clear-device').disabled = disabled || !(showingDevice() || waitingFor === 'device' && unsupported);
    byId('hierarchy-clear-search').disabled = disabled || !pickerSearch.value;
    byId('discard-hierarchy').hidden = !state?.pendingHierarchy;
    byId('discard-hierarchy').disabled = disabled;
    byId('precedence').disabled = disabled;
    byId('inspect-current').disabled = disabled;
    byId('enforce').disabled = disabled || !!waitingFor || input?.mode === 'clear';
    byId('remove-requirement').disabled = disabled || !!waitingFor;
    byId('inherit-below').disabled = disabled || !!waitingFor || !!preview?.error || awaitingPreview;
    for (const id of ['special-fields','notice-picker','notice-comparison','hierarchy-layers','effective-info']) {
      byId(id).inert = disabled || !!waitingFor;
    }
    if (waitingFor) for (const id of ['mode','values','setting-picker']) byId(id).disabled = true;
    byId('overview-list').inert = disabled;
    byId('validation').inert = disabled;
    byId('review-validation').inert = disabled;
    byId('undo').disabled = disabled || (!inputHistory.length && !state.canUndo);
    const pendingChanges = state && (dirty() || comparingDraft());
    const persistence = state && renderPersistence(pendingChanges);
    byId('review').disabled = disabled || Boolean(preview?.error) ||
      (!pendingChanges && (!state.canSave || hasErrors(state.impact)));
    const primary = editorPrimaryAction(pendingChanges, retryMessage, persistence?.save);
    setText('review', primary.label);
    byId('review').classList.toggle('primary', primary.action !== 'saveCopy');
    byId('reload').hidden = !stale || !state;
    byId('reload').disabled = !!pending;
    const invalid = disabled || hasErrors(state.impact);
    byId('apply').disabled = invalid || (!state.changes.length && !state.pendingHierarchy);
    byId('save').disabled = invalid || !state.canSave;
    byId('copy').disabled = invalid || !state.canSave;
    byId('back').disabled = Boolean(pending);
    byId('variants').querySelectorAll('button').forEach(element => { element.disabled = disabled; });
    byId('devices').querySelectorAll('button').forEach(element => { element.disabled = disabled; });
    const changeCount = state?.changes.length || 0;
    if (stale) setText('draft-status', 'Review data changed');
    else if (pending) setText('draft-status', 'Working…');
    else if (preview?.error) setText('draft-status', 'Fix the requirement to continue');
    else if (state && hasErrors(preview?.impact || state.impact)) setText('draft-status', 'Resolve policy errors before applying or saving');
    else if (state && dirty()) setText('draft-status', 'Editing · Draft kept in this VS Code session');
    else if (retryMessage) setText('draft-status', 'File saved · Review unchanged');
    else if (state?.pendingHierarchy) setText('draft-status', 'New hierarchy staged' + (changeCount ? ' · ' + countOf(changeCount, 'change') : ''));
    else if (changeCount) setText('draft-status', countOf(changeCount, 'draft change'));
    else setText('draft-status', state?.persistence?.unsaved ? 'Applied to this review · Not saved' :
      state?.persistence?.file ? 'In use for this review' : 'No draft changes');
  }

  ${inheritanceScript}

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
    if (!state.hierarchy && input.text !== (override ?? platform)?.[0]) {
      addNoticeView(byId('effective'), (override ?? platform)?.[0], state.target.dimension);
    }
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
    byId('override-help').hidden = true;
    byId('enforce-field').hidden = !state.hierarchy || !!waitingFor || editScope() === 'device' || input.mode === 'clear';
    byId('enforce').checked = !!input.enforced;
    if (state.hierarchy && !waitingFor) renderHierarchy();
    else setText('unset', inGroup ? 'Inherit default' : 'Clear default');
    byId('mode-help').hidden = !state.hierarchy;
    byId('remove-requirement').hidden = state.hierarchy?.declared === undefined || input.mode === 'clear';
    setText('exact-mode', ['loginBanner','motdBanner','execBanner'].includes(state.target.dimension) ? 'Require banner' : 'Require exact set');
    byId('mode').value = input.mode;
    const special = renderFields();
    markSelectedNotice();
    byId('banner-mode-hint').hidden = !state.notice || !dirty();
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
    byId('notice-comparison').hidden = !state.notice;
    setText('more-variants', state.notice ? 'Show more variants' : 'Show more sets');
    if (state.notice) return renderNoticeVariants(focusIndex);
    byId('notice-comparison').replaceChildren();
    const group = currentGroup();
    const broad = state.hierarchy && !showingDevice() && !waitingFor;
    const {variants, unassessed} = broad ? scopeObservations(state.groups, state.impact.rows, group, editScope()) : state;
    const where = state.version === 2 && state.grouping !== 'platform' ? state.target.group : group?.label;
    setText('variants-title', broad ? 'Observed sets · ' + state.hierarchy.layers.find(layer => layer.scope === editScope()).label :
      state.hierarchy ? 'Observed on ' + deviceName(group) : where ? 'Observed in ' + where : 'Observed sets');
    const assessed = variants.reduce((total, variant) => total + variant.count, 0);
    const count = countOf(assessed, 'assessed capture');
    setText('variants-count', unassessed ? count + ' · ' + number(unassessed) + ' unassessed' : count);
    const list = byId('variants');
    const active = document.activeElement?.dataset.variant;
    list.replaceChildren();
    variants.slice(0, variantLimit).forEach((variant, index) => {
      const row = node('li', undefined, 'variant');
      const info = node('div');
      const usage = number(variant.count) + ' of ' + number(assessed) + (variant.majority && !state.hierarchy ? ' · majority' : '');
      info.append(valueNode(variant.values, '', 'No values observed'), node('p', usage, 'muted small'));
      row.append(info);
      const present = variant.values.length > 0;
      const action = present ? 'Use observed set' : 'Require absence';
      const scope = state.hierarchy && editScope() !== 'device' ? ' at ' + scopeNames[editScope()] + ' scope' : '';
      const use = button(action + scope, () => changeInput({ mode:present ? 'exact' : 'absent', text:variant.values.join('\\n') }));
      use.setAttribute('aria-label', action + (present ? ' ' + variant.values.join(', ') : '') + scope);
      use.dataset.variant = String(index);
      use.disabled = blocked();
      row.append(use);
      list.append(row);
    });
    byId('variants-empty').hidden = variants.length !== 0;
    byId('more-variants').hidden = variants.length <= variantLimit;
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
    const rows = visibleRows(impact).filter(row => filter(comparisonSide === 'before' ? {...row,after:row.before} : row) && (!query || [row.deviceId, row.hostname, vendorName(row.vendor), row.group, row.reason, row.issueSetting || settingName(state.target.dimension), ...(row.otherIssues || [])]
      .some(value => value?.toLowerCase().includes(query))));
    rows.sort((a,b) => priority(a) - priority(b));
    list.replaceChildren();
    const templates = comparisonSide === 'before' ? previousTemplates() : undefined;
    rows.slice(0, deviceLimit).forEach(row => {
      const item = node('li', undefined, 'impact-row');
      const head = node('div', undefined, 'device-title');
      const name = state.hierarchy ? deviceName(row) : row.hostname || row.deviceId;
      const link = button(name, () => {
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
      const original = comparisonSide === 'before';
      const status = original ? row.before : row.after;
      const [label, style] = statuses[status];
      const result = node('span', undefined, 'small outcome');
      if (!original && row.before !== row.after) result.append(node('span', statuses[row.before][0] + ' → ', 'muted'));
      result.append(node('strong', label, style));
      head.append(link, result);
      const context = node('p', [vendorName(row.vendor), state.hierarchy ? row.group : row.hostname && row.hostname !== row.deviceId ? row.deviceId : '', !state.hierarchy && row.group].filter(Boolean).join(' · '), 'muted small');
      const data = node('dl', undefined, 'small');
      const supported = row.issueSetting || labels.capabilities[row.vendor]?.includes(state.target.dimension);
      item.append(head, context);
      if (!selectedOnly && !row.issueSetting && row.expected === undefined) {
        item.append(node('p', status === 'matched' ? 'All required settings match.' : 'No requirements apply.', 'small'));
      } else if (supported) {
        const setting = row.issueSetting || settingName(state.target.dimension);
        const unknown = row.expected?.length === 0 ? 'Cannot verify absence' : 'Could not determine';
        const observed = valueNode(row.observed, unknown, 'No explicit setting', templates);
        data.append(fact('Observed', observed));
        if (!original && !row.issueSetting && row.requirementChanged) {
          data.append(fact('Current rule', valueNode(row.prior.expected, 'Unchecked', 'Require absence', previousTemplates())));
        }
        data.append(fact(original || !comparingDraft() ? 'Current rule' : 'Draft expects', valueNode(row.expected, 'Unchecked', 'Require absence', templates)));
        item.append(node('strong', setting, 'small'), data);
      }
      if (row.reason) item.append(node('p', row.reason, 'muted small'));
      if (row.otherIssues?.length) item.append(node('p', 'Also flagged · ' + row.otherIssues.join(' · '), 'small'));
      if (row.vtyIssues?.length) item.append(node('p', 'Separate VTY checks', 'muted small'));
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
    const status = awaitingPreview ? 'Updating preview…' : !comparingDraft() ? 'Current review' :
      preview?.error ? 'Current review → staged draft' : 'Current review → Draft';
    setText('impact-status', status);
    renderValidation(impact);
    const summary = byId('draft-summary');
    summary.classList.toggle('warning', !assigned(after));
    summary.textContent = (state.pendingHierarchy ? 'New hierarchy · ' : '') + coverageText(after);
    byId('policy-exit').hidden = !assigned(after) && !hasErrors(impact);
    setText('policy-exit', hasErrors(impact) ? 'Invalid policy · Exit 2' : 'Policy exit ' + diffNumber(before.exitCode, after.exitCode));
    byId('policy-exit').className = hasErrors(impact) ? 'error' : after.exitCode === 0 ? 'good' : 'warning';
    byId('policy-gaps').hidden = !before.gaps && !after.gaps;
    setText('policy-gaps', 'Policy gaps ' + diffNumber(before.gaps, after.gaps));
    renderResults(impact);
    renderDevices(impact, focusIndex);
  }

  function renderState() {
    const group = currentGroup();
    const name = state.file || 'Policy draft';
    setText('policy-name', name + ' · v' + state.version);
    byId('hierarchy').hidden = state.version === 3;
    byId('policy-name').title = [name, state.selection, state.grouping].filter(Boolean).join(' · ');
    setText('setting', settingName(state.target.dimension));
    const heading = waitingFor ? scopeNames[waitingFor] + ' · No target selected' :
      state.hierarchy ? state.hierarchy.layers.find(layer => layer.scope === editScope()).label : group?.label || vendorName(state.target.vendor);
    setText('target', 'Editing · ' + heading);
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
    byId('precedence-field').hidden = !state.hierarchy;
    if (state.hierarchy) {
      const order = state.hierarchy.layers.map(layer => layer.scope);
      byId('precedence').value = state.hierarchy.precedence || 'role-wins';
      setText('order-help', order.map(key => scopeNames[key]).join(' → ') + '. Applies across this policy. Roles stay within each site.');
      renderPicker();
    }
    for (const id of ['target-fields','effective-info','requirement-fields']) byId(id).hidden = !!waitingFor;
    byId('hierarchy-inheritance').hidden = !state.hierarchy || !!waitingFor;
    byId('observed-section').hidden = !!waitingFor;
    byId('preview-fact').hidden = !state.hierarchy || !showingDevice();
    byId('target-field').hidden = state.version !== 2 || state.groups.length < 2;
    const picker = byId('target-picker');
    picker.replaceChildren(...(state.version === 3 ? [] : state.groups).map((candidate, index) => {
      const option = node('option', candidate.label);
      option.value = String(index);
      option.selected = candidate === group;
      return option;
    }));
    byId('editor').hidden = false;
    renderDraftPaths();
    renderTemplatePicker();
    renderForm();
    renderVariants();
    renderImpact();
    updateControls();
  }

  byId('inspect-coverage').addEventListener('click', () => {
    inspect(false, 'all');
    byId('impact-title').focus();
  });

  function openReview() {
    const { before, after, rows } = state.impact;
    setText('review-title', comparingDraft() ? 'Review policy changes' : 'Review current policy');
    const failures = rows.filter(filters['newly-failing']);
    const resolved = rows.filter(filters.resolved).length;
    const noLongerCovered = rows.filter(filters['no-longer-covered']).length;
    const settingImpact = [number(failures.length) + ' newly failing', number(resolved) + ' resolved',
      number(noLongerCovered) + ' no longer covered'];
    const gaps = before.gaps || after.gaps ? ' · Policy gaps ' + diffNumber(before.gaps, after.gaps) : '';
    renderValidation(state.impact, true);
    const exit = hasErrors(state.impact) ? 'Invalid policy · Exit 2' : !assigned(after) ? 'No devices evaluated' :
      'Policy exit ' + diffNumber(before.exitCode, after.exitCode);
    const delta = requirementDelta(state.impact);
    setText('review-impact', 'Whole policy · ' + settingImpact.join(' · ') + '. ' + exit + gaps + '.' + (delta ? ' ' + delta + '.' : ''));
    byId('review-coverage').className = !assigned(after) || after.untargeted ? 'warning' : '';
    const inactive = state.impact.diagnostics?.filter(issue => issue.code === 'fully-overridden') || [];
    if (inactive.length) byId('review-coverage').className = 'warning';
    const warning = inactive.length ? ' ' + countOf(inactive.length, 'requirement') +
      (inactive.length === 1 ? ' applies' : ' apply') + ' to zero devices because other rules take precedence. See Policy checks.' : '';
    setText('review-coverage', coverageText(after) + warning);
    const originals = previousTemplates();
    const evidence = failures.slice(0, 3).map(policyRow).map(row => {
      const item = node('li');
      const where = row.hostname || row.deviceId;
      const issue = row.issueSetting || settingName(state.target.dimension);
      item.append(node('strong', where + ' · New mismatch · ' + issue, 'warning'));
      if (row.observed && row.expected) {
        const detail = node('p', undefined, 'small');
        detail.append('Observed ', valueNode(row.observed, 'Could not determine', 'No explicit setting', originals), ' · Expected ',
          valueNode(row.expected, 'Unchecked', 'Require absence'));
        item.append(detail);
      }
      return item;
    });
    if (failures.length > evidence.length) evidence.push(node('li', 'See all newly failing devices in Fleet impact.', 'small muted'));
    byId('review-evidence').replaceChildren(...evidence);
    const changes = state.changes.map(change => {
      const item = node('li');
      if (change.template) {
        describeNoticeChange(item, change.template);
        return item;
      }
      if (change.precedence) {
        const name = order => order === 'site-wins' ? 'Site overrides Role' : 'Role overrides Site';
        item.append(node('h3', 'Policy precedence · all devices'), node('p',
          name(change.precedence.before) + ' → ' + name(change.precedence.after)),
          node('p', 'Membership and saved exceptions stay in place. Where both levels enforce a setting, the first in the order wins.', 'small muted'));
        return item;
      }
      const group = state.groups.find(candidate => candidate.vendor === change.vendor && candidate.group === change.group);
      const place = change.hierarchyLabel || (change.group === undefined ? vendorName(change.vendor) + ' · Platform default' : group?.label || change.group);
      const inheritedLabel = change.inheritedScope ? 'Inherit from ' + scopeNames[change.inheritedScope] : 'Inherit default';
      const label = change.hierarchyLabel && !change.inherited ? 'No local requirement' :
        change.group === undefined && !change.hierarchyLabel ? 'Unchecked' : inheritedLabel + ' · ' +
        (change.inherited?.length ? change.inherited.map(value => displayValue(value)).join(', ') : change.inherited ? 'Require absence' : 'Unchecked');
      const details = node('dl');
      details.append(fact(change.beforeEnforced ? 'Before · enforced' : 'Before', valueNode(change.before, label, 'Require absence', originals)),
        fact(change.afterEnforced ? 'Draft · enforced' : 'Draft', valueNode(change.after, label, 'Require absence')));
      item.append(node('h3', settingName(change.dimension)), node('p', place, 'small'));
      if (change.coverage) {
        const {effective,overridden} = change.coverage;
        const label = (change.after === undefined ? 'Previously applied to ' : 'Applies to ') +
          countOf(effective, 'inventory device') + (overridden ? ' · ' + number(overridden) + ' overridden or blocked' : '');
        item.append(node('p', label, effective ? 'small muted' : 'small warning'));
      }
      item.append(details);
      return item;
    });
    if (state.pendingHierarchy) changes.unshift(node('li', 'Create a hierarchy in this review. You can still compare peers.', 'small'));
    if (!changes.length) return notice('No changes to apply.');
    byId('changes').replaceChildren(...changes);
    byId('review-notice').hidden = true;
    dialog.showModal();
    dialog.scrollTop = 0;
    byId('review-title').focus();
  }

  function clearPreviewTimer() {
    clearTimeout(previewTimer);
    previewTimer = undefined;
  }

  // An omitted enforcement flag preserves the saved lock in the host API.
  // Send false explicitly when the user clears the checkbox.
  function editInput() {
    return state.hierarchy ? { ...input, enforced: !!input.enforced } : input;
  }

  function sendPreview() {
    clearPreviewTimer();
    if (!stale && pending !== 'stage' && awaitingPreview) post('preview', { input:editInput(), requestId });
  }

  function replaceInput(next, fromTyping = false) {
    byId('notice-load-error').hidden = true;
    noticeLoad = undefined;
    input = next;
    retryMessage = dirty() ? '' : state.retryMessage || '';
    post('dirty', { dirty:dirty(), input:dirty() ? input : undefined });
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
    if (state.hierarchy && next.mode !== 'clear' && (next.enforced ?? input.enforced)) next = {...next, enforced:true};
    else if (next.enforced !== undefined) { next = {...next}; delete next.enforced; }
    if (blocked() || waitingFor || sameInput(input, next)) return;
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
    if (preview?.error) {
      notice('Fix the invalid value or use Undo before leaving this setting.', true);
      return focusInput();
    }
    clearPreviewTimer();
    afterStage = next;
    action('stage', { input:editInput(), requestId: ++requestId });
  }

  function switchTarget(target) {
    if (sameTarget(target, state.target)) return;
    stageThen(() => action('target', { target }));
  }

  byId('precedence').addEventListener('change', event => {
    const value = event.target.value;
    event.target.value = state.hierarchy.precedence || 'role-wins';
    stageThen(() => action('precedence', { value }));
  });
  byId('enforce').addEventListener('change', event => {
    changeInput({ ...input, enforced: event.target.checked });
  });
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
  byId('inherit-below').addEventListener('click', () => {
    if (!waitingFor && !blocked() && !byId('override-help').hidden) stageThen(() => action('inheritBelow'));
  });
  byId('remove-requirement').addEventListener('click', () => {
    changeInput({mode: 'clear', text: ''});
    byId('mode').focus();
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
    renderVariants(start);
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
  byId('review').addEventListener('click', () => {
    const primary = editorPrimaryAction(dirty() || comparingDraft(), retryMessage, policyStatus(state.persistence || {}).save);
    if (primary.action === 'review') return stageThen(openReview);
    action(primary.action);
  });
  byId('remember').addEventListener('click', () => action('remember'));
  for (const id of ['retry', 'retry-dialog']) byId(id).addEventListener('click', () => action('retryApply'));
  byId('hierarchy').addEventListener('click', () => action('hierarchy'));
  byId('new').addEventListener('click', () => action('new'));
  byId('open').addEventListener('click', () => action('import'));
  byId('reload').addEventListener('click', () => action('reload'));
  byId('discard-hierarchy').addEventListener('click', () => action('reload'));
  byId('apply').addEventListener('click', () => { if (dialog.open) action('apply'); });
  byId('save').addEventListener('click', () => { if (dialog.open) action('saveApply'); });
  byId('copy').addEventListener('click', () => { if (dialog.open) action('saveCopy'); });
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
      retryMessage = message.retryMessage || '';
      const next = pending === 'stage' && afterStage;
      if (!state || !sameTarget(state.target, message.target) || ['apply','saveApply','retryApply','import','reload','hierarchy','new','inheritBelow'].includes(wasAction)) {
        variantLimit = variantPageSize;
        deviceLimit = devicePageSize;
        comparisonSide = 'after';
        byId('filter').value = 'all';
        byId('search').value = '';
      }
      const restoreFocus = finishAction();
      clearPreviewTimer();
      stale = false;
      syncPicker(message, wasAction);
      if (['apply','saveApply','retryApply','import','reload','hierarchy','new'].includes(wasAction)) selectedOnly = false;
      if (wasAction === 'inheritBelow') selectedOnly = true;
      const enteringHierarchy = state && state.version !== 3 && message.version === 3;
      const changeDevice = message.version === 3 && (!state || state.target.group !== message.target.group);
      noticeLoad = undefined;
      byId('notice-load-error').hidden = true;
      state = message;
      focusedDevice = message.focusDevice ?? (changeDevice ? undefined : focusedDevice);
      const current = state.hierarchy ? state.hierarchy.declared : groupTarget() ? state.override : state.platform;
      staged = current === undefined ? { mode: 'clear', text: '' } : current.length
        ? { mode: 'exact', text: current.join('\\n') } : { mode: 'absent', text: '' };
      if (state.hierarchy?.enforced) staged.enforced = true;
      input = staged;
      inputHistory = [];
      typing = awaitingPreview = false;
      preview = undefined;
      notice('');
      renderState();
      if (message.proposalStaged) {
        notice('Observed set staged in this draft. Select Review changes to check the impact and apply it to this review.');
      } else if (wasAction === 'inheritBelow') {
        notice('Narrower overrides removed in the draft. Check the selected setting or use Undo.');
        byId('impact-title').focus();
      } else if (message.inspect) showInspector();
      else if (enteringHierarchy || wasAction === 'hierarchy' || wasAction === 'reload') byId('setting-picker').focus({ preventScroll: true });
      else restoreFocus();
      if (next) next();
    } else if (message.type === 'recover' && state && message.revision === state.revision && !stale) {
      inputHistory = [staged];
      replaceInput(message.input);
      notice('Recovered your unfinished edit. Review it or use Undo to discard it.');
      focusInput();
    } else if (message.type === 'persistence' && state) {
      state.persistence = message.persistence;
      state.retryMessage = message.retryMessage;
      retryMessage = dirty() ? '' : state.retryMessage || '';
      state.file = message.file;
      setText('policy-name', (state.file || 'Policy draft') + ' · v' + state.version);
      updateControls();
    } else if ((message.type === 'applied' || message.type === 'restored') && state) {
      const status = message.type === 'restored' ? 'Previous review restored · Files unchanged' :
        message.saved ? 'Saved and applied to this review' :
        message.matchesFile ? 'Applied · Matches the saved file' :
        state.persistence?.unsaved ? 'Applied to this review · Not saved' : 'Applied to this review';
      if (message.type === 'restored') {
        comparisonSide = 'after';
        selectedOnly = false;
        byId('filter').value = 'all';
        byId('search').value = '';
        renderImpact();
      }
      notice(status + '. ' + coverageText(state.impact.after));
      setText('draft-status', status);
    } else if (message.type === 'noticeEdit') {
      acceptNoticeEdit(message);
    } else if (message.type === 'preview') {
      if (pending === 'stage' || !state || stale || message.revision !== state.revision || message.requestId !== requestId) return;
      preview = message;
      awaitingPreview = false;
      renderForm();
      renderImpact();
      updateControls();
    } else if (message.type === 'stale' || message.type === 'error' || message.type === 'info') {
      if (message.type === 'error' && noticeLoad && !pending) {
        noticeLoad = undefined;
        const failed = byId('notice-load-error');
        failed.textContent = message.message;
        failed.hidden = false;
        failed.scrollIntoView({block:'nearest'});
        return;
      }
      const wasPending = pending;
      if (message.retry) state.retryMessage = retryMessage = message.message;
      if (wasPending === 'saveCopy' && message.type === 'info' && dialog.open && message.copy) dialog.close();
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
      if (dialog.open && !byId('review-notice').hidden) byId('review-notice').scrollIntoView({block:'nearest'});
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
