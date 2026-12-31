import { layoutBuilderModel, layoutBuilderScript } from './layoutBuilder';
import { layoutPreviewModel, layoutPreviewScript } from './layoutPreview';

export function layoutHtml(nonce: string): string {
  const safeNonce = nonce.replace(/[^a-zA-Z0-9+/_=-]/g, '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Repository layout</title>
<style nonce="${safeNonce}">
:root {
  color-scheme: light dark;
  --bg:var(--vscode-editor-background);
  --fg:var(--vscode-editor-foreground);
  --surface:var(--vscode-sideBar-background, var(--bg));
  --border:var(--vscode-panel-border, var(--vscode-widget-border, #7778));
  --focus:var(--vscode-focusBorder);
  --hover:var(--vscode-list-hoverBackground);
  --link:var(--vscode-textLink-foreground);
  --muted:var(--vscode-descriptionForeground);
  --warn:var(--vscode-editorWarning-foreground, #bb832c);
  --good:var(--vscode-charts-green, #4c9c78);
  --mono:var(--vscode-editor-font-family, monospace);
}
* { box-sizing:border-box; min-width:0; }
[hidden] { display:none !important; }
html { scroll-padding-block:12px 90px; }
body { margin:0; padding:0; overflow-wrap:anywhere; background:var(--bg); color:var(--fg); font:13px/1.45 var(--vscode-font-family, system-ui); }
main { max-width:1260px; margin:auto; padding:22px clamp(14px, 3vw, 42px) 0; }
h1,h2,p,ul { margin:0; }
h1 { font-size:26px; font-weight:650; line-height:1.18; letter-spacing:-.02em; }
h2 { font-size:16px; font-weight:620; }
a,summary { color:var(--link); }
summary,button,input[type=checkbox],.checks label { cursor:pointer; }
button,input,textarea,select { padding:5px 8px; border:1px solid var(--vscode-input-border, var(--border)); border-radius:4px; font:inherit; }
button { background:var(--vscode-button-secondaryBackground,var(--surface)); color:var(--vscode-button-secondaryForeground,var(--fg)); }
button:enabled:hover { background:var(--vscode-button-secondaryHoverBackground,var(--hover)); }
button:disabled { opacity:.55; cursor:default; }
.primary { background:var(--vscode-button-background); color:var(--vscode-button-foreground); border-color:transparent; padding-inline:14px; }
.primary:enabled:hover { background:var(--vscode-button-hoverBackground); }
.link { color:var(--link); background:transparent; padding:3px 0; border:0; text-align:left; }
.link:enabled:hover,summary:hover { background:var(--hover); text-decoration:underline; }
:focus-visible { outline:2px solid var(--focus); outline-offset:2px; }
input,select,textarea { width:100%; background:var(--vscode-input-background,var(--surface)); color:var(--vscode-input-foreground,var(--fg)); }
input[type=checkbox] { width:15px; height:15px; flex:none; margin:0; accent-color:var(--focus); }
textarea,code,.segment,.path { font:12px/1.55 var(--mono); }
textarea { display:block; resize:vertical; min-height:48px; }
label:not(.checks label) { font-weight:600; }
.muted { color:var(--muted); }
.success { color:color-mix(in srgb, var(--good) 72%, var(--fg)); }
.warning,.issue strong { color:color-mix(in srgb, var(--warn) 70%, var(--fg)); }
.error { color:var(--vscode-errorForeground); }
.row,.checks,.actions { display:flex; flex-wrap:wrap; gap:5px 10px; align-items:center; }
.row { justify-content:space-between; }
.stack,.controls,#segments { display:grid; gap:7px; }
header { margin-bottom:18px; }
header p { margin-top:4px; }
body.vscode-dark { color-scheme:dark; }
#root { font-family:var(--mono); }
.columns { display:grid; grid-template-columns:minmax(0, 1fr) minmax(0, 1.05fr); gap:clamp(20px, 3vw, 42px); align-items:start; }
section { margin-bottom:16px; }
section + section { padding-top:14px; border-top:1px solid var(--border); }
.checks { gap:3px 14px; }
.checks label { display:flex; align-items:center; gap:6px; min-height:25px; }
#builder { background:var(--surface); border-radius:5px; border:1px solid var(--border); }
#builder .stack { padding:0 12px 10px; }
#builder summary { padding:9px 12px; font-weight:600; }
.pair { display:grid; grid-template-columns:minmax(0, 1fr) minmax(150px, 1.42fr); align-items:center; gap:8px; }
.segment { overflow-wrap:anywhere; }
#generated { color:var(--link); }
#generated.warning { color:inherit; }
#pattern-draft { flex:1 1 190px; }
#preview { position:sticky; top:12px; padding-bottom:15px; }
#totals { display:grid; grid-template-columns:repeat(3, 1fr); gap:5px; }
#totals button { text-align:left; padding:7px 8px; color:var(--fg); background:var(--surface); border-color:var(--border); }
#totals button:hover { background:var(--hover); }
#totals button[aria-pressed=true] { border-color:var(--focus); box-shadow:inset 0 0 0 1px var(--focus); }
#totals strong { display:block; font-size:19px; line-height:1.25; font-weight:620; font-variant-numeric:tabular-nums; }
#totals span { color:var(--muted); font-size:12px; }
#hint { padding:2px 0 3px; }
#results { list-style:none; padding:0 6px 0 3px; max-height:clamp(180px, 100vh - 470px, 620px); overflow:auto; scroll-padding-block:4px; }
#results li { border-top:1px solid var(--border); padding:7px 0; }
#results li > button { margin-right:14px; }
#results .path { flex:1 1 190px; }
#results .pair { margin:3px 0; }
#results details { margin-top:4px; }
#results summary { font-size:12px; }
#results details code { display:block; margin-top:6px; }
#results li > .row > span { font-size:12px; }
#results[aria-busy=true] { opacity:.58; }
#pages { margin-left:auto; }
footer { position:sticky; bottom:0; z-index:1; border-top:1px solid var(--border); padding:10px 0; background:var(--bg); }
#status { flex:1 1 210px; }
footer .actions { margin-left:auto; }
#jump,#back-link { display:none; }
#show-all { color:var(--link); }
#show-all[aria-pressed=true] { color:var(--fg); }
@media(max-width:900px) {
  main { max-width:700px; }
  .columns { grid-template-columns:100%; gap:8px; }
  #jump,#back-link { display:inline-block; }
  #preview { position:static; border-top:1px solid var(--border); padding-top:16px; }
  #results { max-height:none; }
}
@media(max-width:355px) {
  #totals { grid-template-columns:repeat(2, 1fr); }
  .pair { grid-template-columns:1fr; gap:2px; }
  #segments { gap:10px; }
}
@media(max-height:680px) {
  #preview { position:static; }
  #results { max-height:none; }
}
</style>
</head>
<body>
<main>
  <header class="row">
    <div>
      <h1>Repository layout</h1>
      <p id="root" class="muted"></p>
      <p id="subfolder" class="warning" hidden></p>
    </div>
    <a id="jump" href="#preview">Jump to preview</a>
  </header>
  <div id="editor" class="columns" inert>
    <div>
      <section class="stack">
        <h2>Scan exclusions</h2>
        <p class="muted">Skip folders at any depth or add one glob per line. You can still lint open files.</p>
        <div id="presets" class="checks" role="group" aria-label="Excluded folders"></div>
        <textarea id="exclusions" aria-label="Exclusion globs" rows="2" spellcheck="false" placeholder="One glob per line, e.g. **/archive/** or **/*.bak"></textarea>
        <p id="staged" class="warning" hidden></p>
      </section>
      <section class="stack">
        <h2>Folder mapping</h2>
        <p class="muted">Match paths relative to this folder. Use fixed text to distinguish layouts and Skip to ignore one folder.</p>
        <details id="builder">
          <summary>Build a pattern from a file</summary>
          <div class="stack">
            <input id="sample-search" type="search" aria-label="Find a sample file" placeholder="Search paths · first 100 matches shown" hidden>
            <select id="sample" aria-label="Sample file"></select>
            <div id="segments"></div>
            <div class="row">
              <div id="pattern-draft">
                <code id="generated"></code>
                <p id="draft-hint" class="muted"></p>
              </div>
              <div class="actions">
                <button id="clear-pattern" class="link" type="button" hidden>Clear draft</button>
                <button id="add-pattern" type="button">Add pattern</button>
              </div>
            </div>
          </div>
        </details>
        <div class="row">
          <label for="patterns">Patterns</label>
          <span class="muted">One per line · Case sensitive</span>
        </div>
        <textarea id="patterns" rows="2" spellcheck="false" placeholder="{site}/{vendor}/{role}/{device}.*"></textarea>
        <details>
          <summary>Pattern examples</summary>
          <p>Use one field per folder. <code>{site}/{role}/{device}.*</code> matches <code>Sydney/access/sw01.cfg</code>.</p>
          <p><code>{site}/*/{deviceType}/{device}.cfg</code> skips one folder and matches .cfg files.</p>
          <p><code>{org}/sites/{site}/{device}.*</code> and <code>{org}/cloud/{dc}/{device}.*</code> use fixed folders.</p>
          <p>Each path should match only one pattern. The vendor folder is a label. Scans detect the actual platform from file contents.</p>
        </details>
      </section>
      <section class="stack">
        <h2>Peer groups</h2>
        <p id="field-hint" class="muted"></p>
        <div id="fields" class="checks" role="group" aria-label="Group by"></div>
      </section>
    </div>
    <section id="preview" class="stack" aria-labelledby="preview-title" tabindex="-1">
      <div class="row">
        <h2 id="preview-title">Live preview</h2>
        <div class="actions"><a href="#editor" id="back-link">Back to settings</a><button id="show-all" class="link" type="button">All files</button></div>
      </div>
      <p id="problem" class="error" hidden></p>
      <div id="totals" role="group" aria-label="Filter results"></div>
      <p id="hint" class="muted"></p>
      <div id="group-head" class="row"><strong id="group-name"></strong><button id="back" class="link" type="button" hidden>All groups</button></div>
      <input type="search" id="query" aria-label="Search preview">
      <div class="row">
        <span id="range" role="status" class="muted" tabindex="-1"></span>
        <div class="actions" id="pages">
          <button type="button" id="previous">Previous</button>
          <button type="button" id="next">Next</button>
        </div>
      </div>
      <ul id="results" aria-label="Preview results"></ul>
    </section>
  </div>
  <footer class="row">
    <p id="status" role="status" class="muted">Loading repository layout…</p>
    <div class="actions">
      <button id="cancel" type="button">Cancel</button>
      <button id="save" class="primary" type="button" disabled>Save layout</button>
    </div>
  </footer>
</main>
<script nonce="${safeNonce}">
  'use strict';
  const host = acquireVsCodeApi();
  const id = name => document.getElementById(name);
  function el(tag, text = '', cls = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = cls;
    return node;
  }

  ${layoutBuilderModel}
  ${layoutPreviewModel}
  ${layoutBuilderScript}
  ${layoutPreviewScript}

  let layout, revision = 0, timer, saving = false;
  const save = id('save');
  function feedback(message, error = false) {
    id('status').textContent = message;
    id('status').className = error ? 'error' : 'muted';
  }

  function changed() {
    clearTimeout(timer);
    const requestId = ++revision;
    save.disabled = true;
    layout = readLayout();
    showFields();
    id('results').setAttribute('aria-busy', 'true');
    if (draft?.error) return invalid(draft.error);
    feedback('Updating preview…');
    timer = setTimeout(() => host.postMessage({ type:'preview', requestId, layout }), 150);
  }

  function invalid(message) {
    feedback(message, true);
    id('results').setAttribute('aria-busy', 'false');
    showProblem(message);
  }

  function init(data) {
    id('root').textContent = data.root;
    if (data.subfolder) {
      id('subfolder').hidden = false;
      id('subfolder').textContent = 'This layout applies to the whole repository. The current report covers only ' + data.subfolder + '.';
    }
    selected = data.layout.groupBy;
    patterns.value = data.layout.patterns.join('\\n');
    const exclude = data.layout.exclude.slice();
    if (data.stagedExclude && !exclude.some(item => item.toLowerCase() === data.stagedExclude.toLowerCase())) {
      exclude.unshift(data.stagedExclude);
      id('staged').hidden = false;
      id('staged').textContent = 'Added ' + data.stagedExclude + '. Review excluded files before saving.';
      const dismiss = () => { id('staged').hidden = true; };
      exclusions.addEventListener('input', dismiss, { once:true });
      id('presets').addEventListener('change', dismiss, { once:true });
    }
    exclusions.value = exclude.join('\\n');
    samples = data.samples;
    id('sample-search').hidden = samples.length <= 100;
    id('builder').hidden = !samples.length;
    id('builder').open = !!samples.length && !patterns.value && !data.stagedExclude;
    loadSamples();
    id('editor').inert = false;
    changed();
    if (data.stagedExclude) filter = 'excluded';
  }

  window.addEventListener('message', event => {
    const data = event.data;
    if (data.type === 'init' && !layout) return init(data);
    if (data.requestId !== revision && layout) return;
    if (data.error) {
      if (!saving) return invalid(data.error);
      feedback(data.error, true);
      saving = save.disabled = id('editor').inert = id('cancel').disabled = false;
      save.focus();
      return;
    }
    if (data.type !== 'preview' || saving) return;
    id('results').setAttribute('aria-busy', 'false');
    showProblem('');
    updateResults(data.rows, layout.patterns.length > 0);
    if (!draft && sample.value && !id('sample-search').value && !id('builder').contains(document.activeElement)
      && data.rows.find(row => row.path === sample.value)?.status === 'excluded') {
      const included = data.rows.find(row => row.status !== 'excluded');
      if (included) loadSamples(included.path);
    }
    save.disabled = !!draft;
    const warning = index.counts.all && index.counts.all === index.counts.excluded
      ? 'All files will be excluded. This folder will have no scan results.'
      : layout.groupBy.length && index.counts.all && !index.counts.mapped
        ? 'No files can vote in peer groups. Included files still get security scans.' : '';
    if (warning && !draft) feedback(warning, true);
    else feedback(draft ? 'Choose Add pattern or Clear draft before saving.' : 'Save to .sentriflow-layout.json in this folder.');
  });

  save.addEventListener('click', () => {
    if (save.disabled || saving) return;
    saving = id('editor').inert = save.disabled = id('cancel').disabled = true;
    feedback('Saving layout…');
    host.postMessage({ type:'save', requestId:++revision, layout });
  });
  id('cancel').addEventListener('click', () => host.postMessage({ type:'cancel' }));
  host.postMessage({ type:'ready' });
</script>
</body>
</html>`;
}
