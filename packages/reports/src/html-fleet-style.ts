export const fleetStyles = String.raw`
.fleet-hero .lead { max-width: 72ch; }
.fleet-hero h2.fleet-headline { margin-top: .3rem; font-size: clamp(1.75rem, 4vw, 2.7rem); letter-spacing: -.04em; }
.fleet-facts { grid-template-columns: repeat(4, minmax(0, 1fr)); margin-bottom: 1rem; }
.fleet-note { margin-top: .55rem; color: var(--muted); }
.fleet-policy { display: flex; align-items: baseline; flex-wrap: wrap; gap: .35rem .6rem; margin-block: .75rem; }
.fleet-policy span:last-child:not(.badge) { color: var(--muted); font-size: .9rem; }
.fleet-links { display: flex; flex-wrap: wrap; gap: .45rem 1rem; margin-top: .9rem; }
.fleet-links a { font-size: .9rem; font-weight: 650; }
.fleet-table table { table-layout: fixed; min-width: 42rem; }
.fleet-table tbody th { background: transparent; font-size: .9rem; }
.fleet-table tbody tr:last-child th { border-bottom: 0; }
.fleet-table tbody tr:nth-child(even) { background: #fbfdfe; }
.fleet-table td, .fleet-table th { overflow-wrap: anywhere; }
.fleet-table tbody .meta, .fleet-table tbody .fleet-value { display: block; margin-top: .28rem; }
.fleet-value { font-family: ui-monospace, monospace; font-size: .85em; }
.fleet-mobile-label { display: none; }
.fleet-agreement-col { width: 30%; }
.fleet-setting-col { width: 26%; }
.fleet-policy-col { width: 29%; }
.fleet-coverage-col { width: 15%; }
.fleet-detail .fleet-table table { table-layout: auto; }
.fleet-detail .fleet-table td, .fleet-detail .fleet-table th { min-width: 6.2rem; }
.fleet-detail .fleet-table td.fleet-wide { min-width: 10rem; }
.fleet-detail { margin-top: .85rem; border: 1px solid var(--line); border-radius: .55rem; }
.fleet-detail > summary { min-height: 2.75rem; padding: .625rem .85rem; color: var(--teal); cursor: pointer; }
.fleet-detail > summary:hover { background: var(--tint); }
.fleet-detail > summary strong { margin-inline-start: .2rem; }
.fleet-detail > summary .meta { margin-inline-start: .45rem; }
.fleet-detail[open] > summary { border-bottom: 1px solid var(--line); }
.fleet-detail-body { min-width: 0; padding: .8rem; }
.fleet-detail-body .fleet-table { margin-top: 0; max-height: min(65vh, 42rem); }
.fleet-detail-body .fleet-note + .fleet-table { margin-top: .65rem; }
.fleet-detail .fleet-table thead th { position: sticky; top: 0; z-index: 1; }
.fleet-members { margin-top: .4rem; border: 1px solid var(--line); border-radius: .35rem; }
.fleet-members summary { min-height: 2.35rem; padding: .4rem .5rem; color: var(--teal); cursor: pointer; font-weight: 650; }
.fleet-members summary:hover { background: var(--tint); }
.fleet-table .fleet-members summary .meta { display: inline; margin-inline-start: .25rem; font-weight: 400; }
.fleet-members-scroll { max-block-size: 15rem; overflow: auto; border-top: 1px solid var(--line); }
.fleet-members-scroll ul { margin: 0; padding: 0; list-style: none; }
.fleet-members-scroll li { padding: .35rem .5rem; }
.fleet-members-scroll li + li { border-top: 1px solid var(--line); }
.fleet-filter { display: flex; align-items: end; gap: .5rem; flex-wrap: wrap; margin: .2rem 0 .8rem; }
.fleet-filter label { display: grid; flex: 1 1 12rem; gap: .2rem; font-size: .86rem; font-weight: 650; }
.fleet-filter [role=status] { flex-basis: 100%; color: var(--muted); font-size: .85rem; }
.fleet-print { overflow-wrap: anywhere; }
.fleet-print-brand { color: #135e4e; font-weight: 800; border-top: 3pt solid #135e4e; padding-top: 10pt; }
@media (max-width: 740px) {
  .fleet-facts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .fleet-table table { min-width: 36rem; }
  .fleet-agreement-table table, .fleet-agreement-table tbody { display: block; min-width: 0; }
  .fleet-agreement-table thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  .fleet-agreement-table tbody tr { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .65rem; padding: .8rem; }
  .fleet-agreement-table tbody tr + tr { border-top: 1px solid var(--line); }
  .fleet-agreement-table tbody th, .fleet-agreement-table tbody td { min-width: 0; padding: 0; border: 0; }
  .fleet-agreement-table tbody th, .fleet-coverage { grid-column: 1 / -1; }
  .fleet-agreement-table tbody th .meta { margin-top: 0; }
  .fleet-mobile-label { display: block; color: var(--muted); font-size: .78rem; font-weight: 650; margin-bottom: .15rem; }
}
@media print {
  .fleet-print-append { break-before: page; }
  .fleet-print h2 { margin: 14pt 0 6pt; font-size: 15pt; }
  #fleet-print-title { margin: 5pt 0 7pt; font-size: 28pt; letter-spacing: -.035em; }
  .fleet-print .fleet-facts { grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 7pt; margin: 10pt 0 7pt; break-inside: avoid; }
  .fleet-print .fleet-facts > div { padding: 5pt 6pt; }
  .fleet-print .fleet-facts dt { font-size: 9pt; }
  .fleet-print .fleet-facts dd { font-size: 16pt; }
  .fleet-print .fleet-note { font-size: 10pt; }
  .fleet-print th, .fleet-print td { padding: 4pt 6pt; min-width: 0; font-size: 10pt; }
  .fleet-print tr { break-inside: avoid; }
}
`;
