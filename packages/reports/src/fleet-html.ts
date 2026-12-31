import { consistencyLabels } from '../../core/src/consistency/types';
import type { FleetSource, FleetException, FleetGap, FleetReport, FleetSummaryRow, FleetVariant } from './fleet';
import { hierarchyCoverageText } from './hierarchy-coverage';
import { fleetFilters } from './html-fleet-filters';
import { fleetStyles } from './html-fleet-style';
import { audienceLabels, contentSecurityPolicy, date, escapeHtml, quantity } from './html-shared';
import { reportStyles } from './html-style';

const searchThreshold = 16;
const percentage = new Intl.NumberFormat('en', { style: 'percent', maximumFractionDigits: 1 });
const method = 'A peer majority requires at least three comparable devices in the same group and platform, with more than half sharing the same set of values. Agreement is weak below 80%, high from 80%, strong from 95% and unanimous at 100%. Verify differences against the intended design before making changes.';
const hierarchyMethod = 'Each device is evaluated against its inherited requirements. Unchecked devices have no requirements. Unassessed devices lack reliable evidence for at least one requirement, even if another setting differs.';
const coverageMethod = 'Absent settings count as comparable. Unassessed settings are excluded from comparable counts. Device totals can overlap across settings and evidence categories.';
const gapMethod = 'No explicit setting means the setting was absent from an interpreted capture. Unassessed means the setting could not be interpreted reliably. The comparison omits excluded devices.';

function badge(label: string): string {
  let colour = '';
  if (['Unanimous', 'Strong agreement', 'High agreement', 'Majority', 'Matches'].includes(label)) colour = ' included';
  if (['Outlier', 'Mismatch', 'Missing inbound ACL', 'Undefined ACL'].includes(label)) colour = ' error';
  if (['Weak agreement', 'No majority', 'Insufficient evidence', 'Incomplete', 'Excluded', 'Unassessed', 'No requirements'].includes(label)) colour = ' warning';
  return `<span class="badge${colour}">${escapeHtml(label)}</span>`;
}

function value(text: string): string {
  return `<span class="fleet-value">${escapeHtml(text)}</span>`;
}

function meta(text: string): string {
  return `<span class="meta">${escapeHtml(text)}</span>`;
}

function ratio(count: number, total: number): string {
  return total ? `${count} / ${total} (${percentage.format(count / total)})` : `${count} / ${total} · no comparable devices`;
}

function decision(fleet: FleetReport): { title: string; next: string } {
  if (!fleet.devices) return {
    title: 'No eligible devices to compare',
    next: 'Collect complete, in-scope captures to compare devices.',
  };
  if (fleet.mismatchDevices) return {
    title: 'Review policy mismatches',
    next: 'Confirm the expected settings and review devices that differ.' + (fleet.policyStatus === 'Incomplete'
      ? ' Resolve policy coverage gaps before relying on the result.' : ''),
  };
  if (fleet.coverage) {
    if (fleet.policyStatus === 'Incomplete') return {
      title: 'Review policy coverage',
      next: 'Check for missing captures or settings that could not be assessed.',
    };
    if (!fleet.coverage.targeted) return {
      title: 'No setting requirements to check',
      next: 'The inventory matches. Add requirements to check device configurations.',
    };
    return fleet.coverage.unchecked ? {
      title: 'Targeted requirements match',
      next: 'Review the unchecked devices to confirm the intended scope.',
    } : {
      title: 'All devices meet their requirements',
      next: 'Review the effective settings and any evidence gaps outside the policy.',
    };
  }
  if (fleet.outlierDevices || fleet.summary.some((row) => row.status === 'No majority')) {
    return {
      title: 'Review differences within peer groups',
      next: 'Check whether the differences reflect the intended design for each group.',
    };
  }
  if (fleet.gapDevices || fleet.excluded || fleet.skipped || fleet.discoveryWarnings || fleet.policyStatus === 'Incomplete') {
    return {
      title: 'Review coverage and absent settings',
      next: 'Verify absent settings and recover complete, current captures for excluded or unassessed evidence.',
    };
  }
  if (fleet.summary.some((row) => row.status === 'Insufficient evidence')) {
    return {
      title: 'Peer comparison needs more evidence',
      next: 'Gather at least three comparable captures per group and setting to assess peer agreement.',
    };
  }
  return {
    title: 'Comparable peers agree within their groups',
    next: 'Review agreement alongside the policy result and evidence coverage below.',
  };
}

function facts(fleet: FleetReport): string {
  if (fleet.coverage) {
    const { matched, mismatched, unassessed, unchecked } = fleet.coverage;
    return `<dl class="metrics fleet-facts">
      <div><dt>Matched</dt><dd>${matched}</dd></div>
      <div><dt>Mismatched</dt><dd>${mismatched}</dd></div>
      <div><dt>Unassessed</dt><dd>${unassessed}</dd></div>
      <div><dt>Unchecked</dt><dd>${unchecked}</dd></div>
    </dl>`;
  }
  return `<dl class="metrics fleet-facts">
    <div><dt>Eligible devices</dt><dd>${fleet.devices}</dd></div>
    <div><dt>Peer outlier devices</dt><dd>${fleet.outlierDevices}</dd></div>
    <div><dt>Devices with policy mismatches</dt><dd>${fleet.expectedSettings ? fleet.mismatchDevices : '—'}</dd></div>
    <div><dt>Eligible devices with evidence gaps</dt><dd>${fleet.gapDevices}</dd></div>
  </dl>`;
}

function scope(fleet: FleetReport): string {
  const coverage = [
    ...(fleet.coverage ? [hierarchyCoverageText(fleet.coverage)] : [
      quantity(fleet.groups, 'peer group'),
      ...(fleet.grouping ? ['Grouped by ' + escapeHtml(fleet.grouping.toLowerCase())] : []),
    ]),
    `${quantity(fleet.excluded, 'device')} excluded`,
    `${quantity(fleet.skipped, 'capture')} skipped`,
    ...(fleet.layoutExcluded ? ['Paths skipped by repository layout · ' + fleet.layoutExcluded] : []),
    ...(fleet.discoveryWarnings ? [quantity(fleet.discoveryWarnings, 'discovery warning')] : []),
  ].join(' · ');
  const order = fleet.hierarchyNote ? `<p class="fleet-note">${escapeHtml(fleet.hierarchyNote)}</p>` : '';
  return `<p class="fleet-note">${coverage}</p>${order}`;
}

function policy(fleet: FleetReport): string {
  const detail = fleet.expectedSettings
    ? `${quantity(fleet.expectedSettings, fleet.hierarchyPolicy ? 'device setting' : fleet.groupScopedPolicy ? 'group-level expectation' : 'expected setting')}${fleet.policyStatus === 'Incomplete' ? ' · some evidence was unavailable' : ''}`
    : fleet.hierarchyPolicy
      ? fleet.policyStatus === 'Incomplete' ? 'Some policy member evidence was unavailable.' : 'All policy members have eligible captures.'
      : 'Peer agreement is advisory.';
  return `<p class="fleet-policy"><strong>Policy comparison</strong> ${badge(fleet.policyStatus)} <span>${detail}</span></p>`;
}

function actionCounts(fleet: FleetReport): string {
  const divided = fleet.summary.filter((row) => row.status === 'No majority').length;
  const insufficient = fleet.summary.filter((row) => row.status === 'Insufficient evidence').length;
  const signals = [
    divided ? `${quantity(divided, 'group and setting comparison')} with no majority` : '',
    insufficient ? `${quantity(insufficient, 'group and setting comparison')} with insufficient evidence` : '',
  ].filter(Boolean);
  return signals.length ? `<p class="fleet-note">${signals.join(' · ')}</p>` : '';
}

function agreementRow(row: FleetSummaryRow, showValues: boolean, hierarchy = false): string {
  const observation = hierarchy ? row.observed : row.majority;
  const comparable = row.compared ? `${row.compared} comparable` : 'No comparable devices';
  const sharedSet = row.majorityCount === undefined ? comparable
    : `${ratio(row.majorityCount, row.compared)} agree${row.outliers ? ` · ${quantity(row.outliers, 'outlier')}` : ''}`;
  const source = row.expectationSource ? meta(row.expectationSource + (row.enforced ? ' · Enforced' : '')) : '';
  const policyCount = row.matches === undefined ? 'No expectation'
    : hierarchy ? row.compared === 0 ? 'Unassessed' : row.mismatches ? 'Mismatch' : 'Matches'
    : `${ratio(row.matches, row.compared)}${row.compared ? ' match' : ''}${row.mismatches ? ` · ${quantity(row.mismatches, 'mismatch', 'mismatches')}` : ''}`;
  return `<tr role="row">
    <th scope="row" role="rowheader">${escapeHtml(row.setting)}${meta(row.group)}</th>
    <td role="cell"><span class="fleet-mobile-label" aria-hidden="true">${hierarchy ? 'Evidence' : 'Peer agreement'}</span>${badge(row.status)}${hierarchy ? '' : meta(sharedSet)}${showValues && observation !== undefined ? value(observation) : ''}</td>
    <td role="cell"><span class="fleet-mobile-label" aria-hidden="true">Policy matches</span>${escapeHtml(policyCount)}${source}${showValues && row.expected !== undefined ? value(row.expected) : ''}</td>
    <td role="cell" class="fleet-coverage"><span class="fleet-mobile-label" aria-hidden="true">Coverage</span>${row.compared} / ${row.devices} comparable${row.unassessed ? meta(`${row.unassessed} unassessed`) : ''}${row.gapDevices ? meta(quantity(row.gapDevices, 'device with a gap', 'devices with gaps')) : ''}</td>
  </tr>`;
}

function agreementTitle(fleet: FleetReport): string {
  return fleet.hierarchyPolicy ? 'Device requirements' : 'Setting agreement';
}

function agreement(fleet: FleetReport): string {
  return `<section id="fleet-agreement" class="card" aria-labelledby="fleet-agreement-title">
    <h2 id="fleet-agreement-title">${agreementTitle(fleet)}</h2>
    <p class="subtitle">${fleet.hierarchyPolicy ? hierarchyMethod : method}</p>
    <p class="section-note">${coverageMethod}</p>
    ${fleet.summary.length ? `<div class="table-wrap fleet-table fleet-agreement-table">
      <table role="table" aria-labelledby="fleet-agreement-title"><thead role="rowgroup"><tr role="row">
        <th scope="col" role="columnheader" class="fleet-setting-col">${fleet.hierarchyPolicy ? 'Setting and member' : 'Setting and group'}</th>
        <th scope="col" role="columnheader" class="fleet-agreement-col">${fleet.hierarchyPolicy ? 'Device evidence' : 'Observed peer agreement'}</th>
        <th scope="col" role="columnheader" class="fleet-policy-col">Matches to expected settings</th>
        <th scope="col" role="columnheader" class="fleet-coverage-col">Coverage</th></tr></thead>
        <tbody role="rowgroup">${fleet.summary.map((row) => agreementRow(row, fleet.audience !== 'executive', fleet.hierarchyPolicy)).join('')}</tbody>
      </table>
    </div>` : `<p class="empty">${fleet.hierarchyPolicy ? 'No eligible devices were available.' : 'No comparable groups were available.'}</p>`}
  </section>`;
}

function groupCell(row: FleetVariant | FleetException | FleetGap): string {
  return `<th scope="row">${escapeHtml(row.setting)}${row.group ? meta(row.group) : ''}</th>`;
}

function deviceEvidence(row: FleetSource): string {
  const file = row.file && row.file !== row.device ? meta(row.file) : '';
  const lines = row.lines ? meta(`Source ${row.lines.includes(',') ? 'lines' : 'line'} ${row.lines}`) : '';
  const identity = row.inventoryId && row.inventoryId !== row.device ? meta('Inventory ID · ' + row.inventoryId) : '';
  return `${escapeHtml(row.device)}${identity}${file}${lines}`;
}

function variantMembers(row: FleetVariant): string {
  const members = row.members ?? [];
  if (!members.length) return '';
  return `<details class="fleet-members" data-fleet-members>
    <summary>Device evidence <span class="meta" data-fleet-member-count>${quantity(members.length, 'device')}</span></summary>
    <div class="fleet-members-scroll" tabindex="0" role="region" aria-label="Devices in ${escapeHtml(row.variant)}">
      <ul role="list">${members.map((member) => `<li>${deviceEvidence(member)}</li>`).join('')}</ul>
    </div>
  </details>`;
}

function variantRow(row: FleetVariant): string {
  return `<tr>${groupCell(row)}<td class="fleet-wide">${value(row.observed)}${meta(row.variant)}${variantMembers(row)}</td>
    <td>${row.count} / ${row.compared}${meta('comparable devices')}</td>
    <td>${badge(row.peerStatus)}</td><td>${badge(row.policyStatus)}${row.expected === undefined ? '' : value(row.expected)}</td></tr>`;
}

function exceptionRow(row: FleetException): string {
  return `<tr>${groupCell(row)}<td class="fleet-wide">${deviceEvidence(row)}</td><td class="fleet-wide">${value(row.observed)}</td>
    <td>${badge(row.peerStatus)}${row.majority === undefined ? '' : value(row.majority)}</td>
    <td>${badge(row.policyStatus)}${row.expected === undefined ? '' : value(row.expected)}</td></tr>`;
}

function gapRow(row: FleetGap): string {
  return `<tr>${groupCell(row)}<td class="fleet-wide">${deviceEvidence(row)}</td><td>${badge(row.kind)}</td><td class="fleet-wide">${escapeHtml(row.reason)}</td></tr>`;
}

function disclosure(id: string, title: string, label: string, headers: string[], rows: string[], note = '', searchable = rows.length >= searchThreshold): string {
  const filter = !searchable ? '' : `<form class="fleet-filter" data-fleet-filter hidden>
    <label>Search ${label}${id === 'variants' ? ' or devices' : ''}<input type="search" autocomplete="off" aria-controls="fleet-${id}-rows"></label>
    <button type="button">Clear search</button><p role="status"></p>
  </form>`;
  return `<details class="fleet-detail" data-fleet-panel>
    <summary><strong>${title}</strong><span class="meta">${quantity(rows.length, 'row')}</span></summary>
    <div class="fleet-detail-body">
      ${note ? `<p class="fleet-note">${note}</p>` : ''}
      ${rows.length ? `${filter}<div class="table-wrap fleet-table" tabindex="0" role="region" aria-label="${title} table">
        <table><thead><tr>${headers.map((name) => `<th scope="col">${name}</th>`).join('')}</tr></thead>
          <tbody id="fleet-${id}-rows">${rows.join('')}</tbody></table>
      </div>` : `<p class="empty">No ${label} recorded.</p>`}
    </div>
  </details>`;
}

function searchableVariants(fleet: FleetReport): boolean {
  return fleet.variants.length >= searchThreshold
    || fleet.variants.reduce((total, variant) => total + (variant.members?.length ?? 0), 0) >= searchThreshold;
}

export function fleetScript(fleet: FleetReport): string {
  return fleet.audience !== 'executive' && (searchableVariants(fleet) || fleet.exceptions.length >= searchThreshold || fleet.gaps.length >= searchThreshold) ? fleetFilters : '';
}

export function fleetOverview(fleet: FleetReport, standalone = false): string {
  const heading = standalone ? 'h1' : 'h2';
  const { title, next } = decision(fleet);
  return `<section id="fleet-overview" class="card hero fleet-hero" aria-labelledby="fleet-overview-title" tabindex="-1">
    <p class="hero-label">Configuration consistency</p>
    <${heading} id="fleet-overview-title" class="fleet-headline">${title}</${heading}>
    <p class="lead">${next}</p>
    ${facts(fleet)}
    ${policy(fleet)}
    ${scope(fleet)}
    ${actionCounts(fleet)}
    <div class="fleet-links"><a href="#fleet-agreement">Review ${agreementTitle(fleet).toLowerCase()}</a>${fleet.audience === 'executive' ? '' : '<a href="#fleet-evidence">Review technical evidence</a>'}</div>
  </section>`;
}

export function fleetEvidence(fleet: FleetReport): string {
  const setting = fleet.hierarchyPolicy ? 'Setting and member' : 'Setting and group';
  const status = fleet.hierarchyPolicy ? 'Evidence' : 'Peer status';
  const instructions = fleet.hierarchyPolicy
    ? 'Expand device evidence to inspect source lines.'
    : 'Each variant is a distinct set observed for one setting in one peer group. Expand device evidence to see its members.';
  const technical = fleet.audience === 'executive' ? '' : `<section id="fleet-evidence" class="card" aria-labelledby="fleet-evidence-title">
    <h2 id="fleet-evidence-title">Technical evidence</h2>
    ${disclosure('variants', 'Observed variants', 'variants', [setting, 'Observed settings', 'Coverage', status, 'Policy comparison'], fleet.variants.map(variantRow), instructions, searchableVariants(fleet))}
    ${disclosure('exceptions', fleet.hierarchyPolicy ? 'Policy exceptions' : 'Peer and policy exceptions', 'exceptions', [setting, 'Device and source', 'Observed settings', fleet.hierarchyPolicy ? status : 'Peer majority', 'Expected settings'], fleet.exceptions.map(exceptionRow))}
    ${disclosure('gaps', 'Evidence gaps and exclusions', 'evidence gaps', [setting, 'Device and source', 'Gap', 'Reason'], fleet.gaps.map(gapRow), gapMethod)}
  </section>`;
  return `${agreement(fleet)}${technical}`;
}

function printSettings(fleet: FleetReport): string {
  const rows = Object.values(consistencyLabels).flatMap((setting) => {
    const checks = fleet.summary.filter((row) => row.setting === setting);
    if (!checks.length) return [];
    const [single] = checks;
    const assessed = checks.filter((row) => row.matches !== undefined);
    const agreement = fleet.hierarchyPolicy ? String(assessed.length)
      : checks.length === 1 && single?.majorityCount !== undefined
      ? `${escapeHtml(single.status)} · ${ratio(single.majorityCount, single.compared)} agree`
      : ['Unanimous', 'Strong agreement', 'High agreement', 'Weak agreement', 'Majority', 'No majority', 'Insufficient evidence']
      .map((status) => [status, checks.filter((row) => row.status === status).length] as const)
      .filter(([, count]) => count > 0).map(([status, count]) => `${status} (${count})`).join(' · ');
    const compared = checks.reduce((total, row) => total + row.compared, 0);
    const devices = checks.reduce((total, row) => total + row.devices, 0);
    const matches = assessed.reduce((total, row) => total + (row.matches ?? 0), 0);
    const policyCompared = assessed.reduce((total, row) => total + row.compared, 0);
    return [`<tr><th scope="row">${setting}</th><td>${agreement}</td><td>${compared} / ${devices}</td>
      <td>${assessed.length ? ratio(matches, policyCompared) : 'No expectation'}</td></tr>`];
  });
  return rows.length ? `<h2>${agreementTitle(fleet)}</h2><table>
    <thead><tr><th scope="col">Setting</th><th scope="col">${fleet.hierarchyPolicy ? 'Members with requirement' : 'Peer group results'}</th><th scope="col">Comparable devices</th>
      <th scope="col">Policy matches</th></tr></thead><tbody>${rows.join('')}</tbody>
  </table>` : '';
}

export function fleetPrint(fleet: FleetReport, standalone = false): string {
  const heading = standalone ? 'h1' : 'h2';
  const { title, next } = decision(fleet);
  return `<article id="fleet-print" class="print-only fleet-print${standalone ? '' : ' fleet-print-append'}" aria-labelledby="fleet-print-title">
    <p class="fleet-print-brand">SentriFlow Fleet Consistency Overview · ${audienceLabels[fleet.audience]}</p>
    <${heading} id="fleet-print-title">${title}</${heading}>
    <p>${next}</p>
    ${facts(fleet)}
    ${policy(fleet)}
    ${scope(fleet)}
    ${actionCounts(fleet)}
    ${printSettings(fleet)}
    <p class="fleet-note">${fleet.hierarchyPolicy ? hierarchyMethod : method}</p>
    <p class="fleet-note">${coverageMethod}</p>
  </article>`;
}

export function renderFleetHtml(fleet: FleetReport): string {
  const styles = reportStyles + fleetStyles;
  const script = fleetScript(fleet);
  const csp = contentSecurityPolicy(styles, script);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<title>SentriFlow Fleet Consistency Report</title>
<style>${styles}</style>
</head>
<body>
<div class="screen-only">
  <a class="skip" href="#fleet-overview">Skip to fleet overview</a>
  <header class="site-header">
    <div class="frame">
      <div class="masthead">
        <div class="brand"><span class="mark" aria-hidden="true">S</span>SentriFlow</div>
        <div class="report-meta"><span class="audience">${audienceLabels[fleet.audience]}</span>${date(fleet.generatedAt)}</div>
      </div>
      <nav class="nav" aria-label="Fleet report sections">
        <a href="#fleet-overview">Overview</a><a href="#fleet-agreement">${agreementTitle(fleet)}</a>
        ${fleet.audience === 'executive' ? '' : '<a href="#fleet-evidence">Technical evidence</a>'}
      </nav>
    </div>
  </header>
  <main class="frame">
    ${fleetOverview(fleet, true)}
    ${fleetEvidence(fleet)}
  </main>
</div>
${fleetPrint(fleet, true)}
${script ? `<script>${script}</script>` : ''}
</body>
</html>`;
}
