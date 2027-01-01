export const reportStyles = String.raw`
:root {
  color-scheme: light;
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  --ink: #102b3a;
  --muted: #466072;
  --teal: #106858;
  --accent: #157f71;
  --paper: #fff;
  --canvas: #edf3f6;
  --line: #d6e2e8;
  --tint: #f4f8fa;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--canvas); color: var(--ink); font-size: 1rem; line-height: 1.5; }
h1, h2, h3, p, dl { margin: 0; }
h1, h2, h3 { line-height: 1.16; }
h1 { margin-top: .3rem; font-size: clamp(2rem, 4.5vw, 3.3rem); letter-spacing: -.05em; }
h2 { font-size: clamp(1.4rem, 3vw, 1.9rem); letter-spacing: -.03em; }
h3 { font-size: 1.05rem; }
a { color: var(--teal); text-underline-offset: .2em; }
a:hover { text-decoration-thickness: .12em; }
:focus-visible { outline: 3px solid var(--teal); outline-offset: 3px; }
[hidden] { display: none !important; }
.frame { width: min(1100px, calc(100% - 3rem)); margin-inline: auto; }
.site-header { background: var(--paper); border-bottom: 1px solid var(--line); }
.masthead, .brand, .report-meta, .nav { display: flex; align-items: center; }
.masthead { justify-content: space-between; gap: .75rem 2rem; flex-wrap: wrap; padding-block: 1.1rem; }
.brand { gap: .65rem; font-weight: 750; }
.mark {
  display: grid;
  width: 2rem;
  height: 2rem;
  place-items: center;
  border-radius: .5rem;
  background: var(--teal);
  color: white;
  font-weight: 800;
}
.report-meta { gap: .45rem .85rem; flex-wrap: wrap; color: var(--muted); font-size: .85rem; }
.audience { padding: .2rem .65rem; border: 1px solid var(--line); border-radius: 999px; font-weight: 650; }
.nav { gap: .55rem 1.55rem; flex-wrap: wrap; padding: .65rem 0; border-top: 1px solid var(--line); }
.nav a { padding-block: .25rem; font-size: .9rem; font-weight: 650; }
.skip { position: absolute; top: 1rem; left: 1rem; z-index: 1; padding: .6rem 1rem; background: white; }
.skip:not(:focus) { clip-path: inset(50%); }
main { display: grid; gap: 1.25rem; padding-block: 1.5rem; }
.card {
  min-width: 0;
  padding: clamp(1.15rem, 3.5vw, 2.15rem);
  border: 1px solid var(--line);
  border-top: 4px solid var(--accent);
  border-radius: .85rem;
  background: var(--paper);
  box-shadow: 0 3px 12px #102b3a08;
  overflow-wrap: anywhere;
}
.hero { background: linear-gradient(120deg, #fff 55%, #f0faf8); }
.hero-label { color: var(--teal); font-size: .88rem; font-weight: 750; }
.lead { max-width: 66ch; margin-top: .7rem; color: var(--muted); font-size: 1.05rem; }
.section-note, .subtitle { margin-top: .5rem; color: var(--muted); }
.section-note, .meta, .fact { font-size: .88rem; }
.meta, .fact { color: var(--muted); }
.metrics {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: .8rem;
  margin-block: 1.4rem;
}
.metrics > div {
  display: flex;
  flex-direction: column-reverse;
  justify-content: flex-end;
  padding: .8rem 1rem;
  border: 1px solid var(--line);
  border-radius: .55rem;
  background: var(--tint);
}
.metrics dt { font-size: .88rem; font-weight: 650; }
.metrics dd { margin: 0; color: var(--teal); font-size: 1.8rem; font-weight: 750; font-variant-numeric: tabular-nums; }
.finding-totals {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: .3rem .85rem;
  color: var(--muted);
  font-size: .9rem;
  font-variant-numeric: tabular-nums;
}
.finding-totals strong { color: var(--ink); }
.excluded-total {
  padding-inline-start: .8em;
  border-inline-start: 1px solid #839ba9;
}
.gaps {
  margin-block: 1rem;
  padding: .75rem 1rem;
  border-inline-start: 3px solid #a76b0b;
  background: #fff8e9;
  color: #5b3b0d;
  border-radius: .25rem;
}
.rule-scope {
  margin-top: .75rem;
  padding: .55rem .7rem;
  border-inline-start: 3px solid var(--accent);
  background: #eaf6f2;
  color: #135e4e;
}
.gaps p + p { margin-top: .28rem; }
.gaps strong { font-weight: 700; }
.priority { margin-top: 1.5rem; }
.priority > h2 { font-size: 1.12rem; }
.priority-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
  gap: .72rem;
  margin: .65rem 0 0;
  padding: 0;
  list-style: none;
}
.priority-list li { padding: .85rem; border: 1px solid var(--line); border-radius: .55rem; background: white; }
.priority-list h3 { margin: .45rem 0 .25rem; line-height: 1.22; }
.priority-list p + p { margin-top: .38rem; }
.badge {
  display: inline-block;
  padding: .12rem .5rem;
  border-radius: .35rem;
  background: #e8f1f5;
  color: #264f64;
  font-size: .78rem;
  font-weight: 700;
}
.badge.error { background: #fce8e5; color: #8a2e27; }
.badge.warning, .badge.excluded { background: #fff0d1; color: #694308; }
.badge.included { background: #e2f2ed; color: #135e4e; }
.action-list { display: grid; gap: .75rem; margin-top: 1rem; }
.action {
  border: 1px solid var(--line);
  border-radius: .55rem;
  padding: .95rem 1rem;
  background: var(--tint);
}
.action .tags { margin-bottom: .45rem; }
.action p, .action h3 + div { margin-top: .35rem; }
.coverage-detail { margin: .75rem 0; color: var(--muted); }
.coverage-detail p + p { margin-top: .3rem; }
.table-wrap { margin-top: 1rem; overflow-x: auto; border: 1px solid var(--line); border-radius: .55rem; }
table { width: 100%; border-collapse: collapse; text-align: left; }
th, td { min-width: 5rem; padding: .6rem .75rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: var(--tint); font-size: .83rem; }
td { font-size: .9rem; }
tbody tr:last-child td { border-bottom: 0; }
td .meta, td .fact { display: block; }
/* Keep compact labels intact. Only the table scrolls when the evidence needs more space. */
#findings th, #coverage th, #findings .badge, #coverage .badge { white-space: nowrap; }
#coverage td:not(:first-child) { overflow-wrap: normal; }
#findings .rule-col { width: 10rem; min-width: 9rem; }
#findings .source-col { min-width: clamp(9rem, 19vw, 12rem); }
#findings .message-col { min-width: clamp(11rem, 23vw, 16rem); }
@media (max-width: 55rem) {
  #findings th, #findings td { padding-inline: .4rem; }
}
tbody tr:target, .action:target { background: #e4f5ef; }
.filters {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  align-items: end;
  gap: .65rem;
  margin-top: 1rem;
}
.filters select { text-overflow: ellipsis; }
.filters label { display: grid; gap: .2rem; min-width: 0; font-size: .85rem; font-weight: 650; }
@media (min-width: 26rem) {
  .filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters label:first-child, .filters .action-filter { grid-column: 1 / -1; }
}
@media (min-width: 60rem) {
  .filters { grid-template-columns: minmax(0, 3fr) minmax(0, 1fr) 10rem 10rem; }
  .filters label:first-child, .filters .device-filter { grid-column: span 2; }
  .filters .action-filter { grid-column: auto; }
}
input, select, button {
  min-width: 0;
  min-height: 2.5rem;
  padding: .4rem .6rem;
  border: 1px solid #839ba9;
  border-radius: .35rem;
  background: white;
  color: var(--ink);
  font: inherit;
}
button { color: var(--teal); font-weight: 650; cursor: pointer; }
.empty { margin-top: .75rem; color: var(--muted); }
#finding-count { margin-top: .7rem; color: var(--muted); font-size: .9rem; }
footer { padding-block: 0 1.5rem; color: var(--muted); font-size: .85rem; overflow-wrap: anywhere; }
.print-only { display: none; }
@media (max-width: 560px) {
  .frame { width: calc(100% - 1.25rem); }
  .masthead { padding-block: .75rem; }
  main { padding-block: .75rem; gap: .75rem; }
  .metrics { gap: .4rem; }
  .metrics > div { padding: .45rem .5rem; }
  .metrics dd { font-size: 1.45rem; }
  .metrics dt { font-size: .78rem; }
}
@page { size: A4 portrait; margin: 13mm 15mm; }
@media print {
  body { color: #132831; background: white; font-size: 11pt; line-height: 1.46; }
  .screen-only { display: none !important; }
  .print-only { display: block; }
  #print-overview h1 { margin: 5pt 0 7pt; font-size: 28pt; letter-spacing: -.035em; }
  #print-overview .print-brand { color: #135e4e; font-weight: 800; border-top: 3pt solid #135e4e; padding-top: 10pt; }
  #print-overview .metrics { margin-block: 13pt 7pt; gap: 8pt; }
  #print-overview .metrics > div { padding: 7pt 10pt; }
  #print-overview .metrics dd { font-size: 18pt; }
  #print-overview .metrics dt, #print-overview .finding-totals { font-size: 10pt; }
  #print-overview .rule-scope { margin-top: 9pt; padding: 6pt 8pt; }
  #print-overview .gaps { margin-block: 11pt; padding: 6pt 8pt; }
  #print-overview h2 { margin-top: 16pt; font-size: 15pt; }
  #print-overview ol { margin: 4pt 0 0; padding-inline-start: 17pt; }
  #print-overview li { break-inside: avoid; padding-block: 8pt; }
  #print-overview li + li { border-top: 1px solid var(--line); }
  #print-overview li::marker { color: #135e4e; font-weight: 750; }
  #print-overview li p + p { margin-top: 2pt; }
  #print-overview .print-action-count { color: var(--muted); font-size: 10pt; }
  #print-overview .print-method { border-top: 1px solid var(--line); margin-top: 7pt; padding-top: 7pt; font-size: 10pt; }
}
`;

export const combinedOverviewStyles = String.raw`
.fleet-snapshot {
  margin-top: 1rem;
  padding: .7rem .9rem;
  border: 1px solid var(--line);
  border-radius: .55rem;
  background: var(--paper);
  font-size: .88rem;
}
.fleet-snapshot-heading, .fleet-snapshot-counts {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: .15em 1em;
}
.fleet-snapshot-heading h2 { font-size: 1.12rem; }
.fleet-snapshot-counts { margin-block: .35em; }
.fleet-snapshot-counts > div { display: flex; gap: .3em; align-items: baseline; }
.fleet-snapshot-counts dd { order: -1; margin: 0; color: var(--teal); font-weight: 750; }
.fleet-snapshot-note { color: var(--muted); }
.fleet-snapshot-note a { font-weight: 650; }
@media print {
  .fleet-snapshot { margin-top: 8pt; padding: 5pt 7pt; break-inside: avoid; font-size: 9pt; }
  #print-overview .fleet-snapshot h2 { margin-top: 0; font-size: 11pt; }
}
`;
