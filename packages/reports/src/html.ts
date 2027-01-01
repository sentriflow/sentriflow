import { fleetOverviewNote, type FleetReport } from './fleet';
import { fleetEvidence, fleetOverview, fleetPrint, fleetScript } from './fleet-html';
import { findingFilters } from './html-filters';
import { fleetStyles } from './html-fleet-style';
import { audienceLabels, contentSecurityPolicy, date, escapeHtml, quantity } from './html-shared';
import { combinedOverviewStyles, reportStyles } from './html-style';
import { safeActionGuidance } from './model';
import type { Action, Assessment, Device, Finding, Level } from './model';

export { renderFleetHtml } from './fleet-html';

const severityLabels: Record<Level, string> = { error: 'Error', warning: 'Warning', info: 'Info' };
const stateLabels: Record<Device['state'], string> = {
  scanned: 'Scanned',
  partial: 'Partial',
  unsupported: 'Unsupported',
  undetected: 'Platform not detected',
  tooLarge: 'Over size limit',
  noStatements: 'No statements',
  error: 'Scan failed',
  missing: 'Missing',
};
const freshnessLabels = { fresh: 'Fresh', stale: 'Stale', unknown: 'Unverified capture time', future: 'Future capture time' };
const scopeLabels = { required: 'Required', optional: 'Optional', unexpected: 'Unexpected' };
const excludedGuidance = {
  title: 'Review excluded evidence',
  recommendation: 'Rescan with complete, current evidence before changing configuration.',
  verification: 'Confirm the evidence is included in the next report, then review the finding.',
};
const method = 'The main totals use complete scans that met the applicable scope and freshness requirements. Suppressed evaluations are counted separately.';

function ruleScopeNotice(report: Assessment): string {
  return report.categoryFiltered
    ? '<p class="rule-scope"><strong>Findings limited to the selected rule category.</strong></p>'
    : '';
}

function severity(level: Level): string {
  return `<span class="badge ${level}">${severityLabels[level]}</span>`;
}

function inclusion(included: boolean): string {
  return included ? '<span class="badge included">Included</span>' : '<span class="badge excluded">Excluded</span>';
}

function headline(report: Assessment): string {
  const { affected, included, total } = report.summary;
  const unit = report.inventory ? 'device' : 'file';
  if (affected > 0) return `${quantity(affected, unit)} ${affected === 1 ? 'needs' : 'need'} priority review`;
  if (included === 0) return total === 0 ? 'No evidence to assess' : 'Coverage needs review';
  return 'No findings in included scans';
}

function nextStep(report: Assessment): string {
  const { affected, total, included, discoveryWarnings } = report.summary;
  if (affected > 0) return 'Start with the first priority action, then rescan to verify the change.';
  if (total === 0) return 'Gather configuration evidence and run a scan.';
  if (included < total || discoveryWarnings) return 'Review coverage and rescan with complete, current evidence.';
  return 'Keep the evidence current and scan again after configuration changes.';
}

function metrics(report: Assessment): string {
  const { included, total, suppressed } = report.summary;
  const unit = report.inventory ? 'Devices' : 'Files';
  return `<dl class="metrics">
    <div><dt>${unit} included</dt><dd>${included} / ${total}</dd></div>
    <div><dt>${unit} excluded</dt><dd>${total - included}</dd></div>
    <div><dt>Suppressed evaluations</dt><dd>${suppressed}</dd></div>
  </dl>`;
}

function findingTotals({ summary }: Assessment): string {
  const { errors, warnings, info, excludedFindings } = summary;
  return `<p class="finding-totals">
    <strong>${quantity(errors + warnings + info, 'included finding')}</strong>
    <span>${quantity(errors, 'error')} · ${quantity(warnings, 'warning')} · ${info} info</span>
    <span class="excluded-total">${quantity(excludedFindings, 'excluded finding')}</span>
  </p>`;
}

function fleetSnapshot(fleet: FleetReport, printed = false): string {
  const titleId = printed ? 'print-fleet-snapshot-title' : 'fleet-snapshot-title';
  const destination = printed ? '#fleet-print' : '#fleet-overview';
  const policyBadge = (fleet.policyStatus === 'Incomplete' || fleet.coverage?.targeted === 0) ? ' warning' : fleet.policyStatus === 'Mismatch' ? ' error' : '';
  return `<aside class="fleet-snapshot" aria-labelledby="${titleId}">
    <div class="fleet-snapshot-heading">
      <h2 id="${titleId}">Fleet consistency</h2>
      <p><strong>Policy comparison</strong> <span class="badge${policyBadge}">${escapeHtml(fleet.policyStatus)}</span></p>
    </div>
    <dl class="fleet-snapshot-counts">
      <div><dt>Distinct eligible devices</dt><dd>${fleet.devices}</dd></div>
      ${fleet.coverage ? `<div><dt>Devices with requirements</dt><dd>${fleet.coverage.targeted}</dd></div>`
        : `<div><dt>Peer outlier devices</dt><dd>${fleet.outlierDevices}</dd></div>`}
      ${fleet.expectedSettings ? `<div><dt>${fleet.coverage ? 'Devices with any mismatch' : 'Devices with policy mismatches'}</dt><dd>${fleet.mismatchDevices}</dd></div>` : ''}
      <div><dt>Eligible devices with evidence gaps</dt><dd>${fleet.gapDevices}</dd></div>
    </dl>
    <p class="fleet-snapshot-note">${escapeHtml(fleetOverviewNote(fleet))} <a href="${destination}">View fleet overview</a></p>
  </aside>`;
}

function coverageGaps(report: Assessment): string {
  const s = report.summary;
  const gaps = [
    [s.missing, 'missing'],
    [s.unexpected, 'unexpected'],
    [s.partial, 'partial'],
    [s.failed, 'scan failed', 'scans failed'],
    [s.unsupported, 'unsupported'],
    [s.undetected, 'platform undetected', 'platforms undetected'],
    [s.tooLarge, 'file over size limit', 'files over size limit'],
    [s.noStatements, 'file without statements', 'files without statements'],
    [s.stale, 'stale'],
    [s.unknownFreshness, 'capture time unverified', 'capture times unverified'],
    [s.future, 'future capture time', 'future capture times'],
  ] as const;
  const detail = gaps.flatMap(([count, singular, plural]) => count
    ? [quantity(count, singular, plural ?? singular)] : []);
  const discovery = s.discoveryWarnings
    ? `<p><strong>${quantity(s.discoveryWarnings, 'discovery warning')}.</strong> Review the scan log for evidence that may have been skipped.</p>`
    : '';
  const excluded = s.layoutExcluded
    ? `<p>Paths skipped by repository layout · ${s.layoutExcluded}. These are outside the scan totals.</p>` : '';
  if (!detail.length && !discovery && !excluded) return '';
  return `<div class="gaps">
    ${detail.length ? `<p><strong>Coverage gaps</strong> · ${detail.join(' · ')}</p>` : ''}
    ${discovery}${excluded}
  </div>`;
}

function verification(text: string, muted = false): string {
  return `<p${muted ? ' class="meta"' : ''}><strong>Verify.</strong> ${escapeHtml(text)}</p>`;
}

function priorityActions(actions: Assessment['actions']): Action[] {
  return actions.filter((action) => action.included).slice(0, 3);
}

function priorityList(actions: Action[], actionRefs: ReadonlyMap<string, string>, inventory: boolean): string {
  if (actions.length === 0) return '';
  return `<div class="priority">
    <h2>Priority actions</h2>
    <ol class="priority-list">${actions.map((action) => `<li>
      ${severity(action.level)}
      <h3><a href="#${actionRefs.get(action.id)}">${escapeHtml(action.title)}</a></h3>
      <p class="fact">${quantity(action.affected, inventory ? 'device' : 'file')} · ${quantity(action.count, 'finding')}</p>
      <p>${escapeHtml(action.recommendation)}</p>
      ${verification(action.verification, true)}
    </li>`).join('')}</ol>
  </div>`;
}

function printOverview(report: Assessment, actions: Action[], fleet?: FleetReport): string {
  const unit = report.inventory ? 'device' : 'file';
  const list = actions.map((action) => {
    const guidance = safeActionGuidance(action.publicRule ? action.ruleId : '', action.level, action.absent);
    return `<li><p><strong>${escapeHtml(guidance.title)}</strong></p>
      <p class="print-action-count">${severityLabels[action.level]} · ${quantity(action.affected, unit)} · ${quantity(action.count, 'finding')}</p>
      <p>${escapeHtml(guidance.recommendation)}</p>
      ${verification(guidance.verification)}</li>`;
  }).join('');
  return `<article id="print-overview" class="print-only" aria-labelledby="print-title">
    <p class="print-brand">SentriFlow Assessment Overview</p>
    <h1 id="print-title">${headline(report)}</h1>
    <p>${nextStep(report)}</p>
    ${ruleScopeNotice(report)}
    ${metrics(report)}
    ${findingTotals(report)}
    ${coverageGaps(report)}
    ${fleet ? fleetSnapshot(fleet, true) : ''}
    ${list ? `<h2>Priority actions</h2><ol>${list}</ol>` : ''}
    <p class="print-method">${method}</p>
  </article>`;
}

interface Detail {
  actionRefs: ReadonlyMap<string, string>;
  deviceRefs: ReadonlyMap<string, string>;
  actionFindings: ReadonlySet<string>;
  deviceFindings: ReadonlySet<string>;
}

function findingsLink(kind: 'action' | 'device', ref: string, label: string): string {
  return `<a href="#findings" data-filter-${kind}="${ref}">${escapeHtml(label)}</a>`;
}

function actionList(report: Assessment, detail: Detail): string {
  const unit = report.inventory ? 'device' : 'file';
  const rows = report.actions.map((action) => {
    const ref = detail.actionRefs.get(action.id) ?? '';
    const guidance = action.included ? action : excludedGuidance;
    const rule = action.ruleId ? ` · ${escapeHtml(action.ruleId)}` : '';
    const count = quantity(action.count, 'finding');
    const findingCount = detail.actionFindings.has(action.id) ? findingsLink('action', ref, count) : count;
    return `<article class="action" id="${ref}">
      <div class="tags">${severity(action.level)} ${inclusion(action.included)}</div>
      <h3>${escapeHtml(guidance.title)}</h3>
      <div class="meta">${quantity(action.affected, unit)} · ${findingCount}${rule}${action.absent ? ' · Omission' : ''}</div>
      <p>${escapeHtml(guidance.recommendation)}</p>
      ${verification(guidance.verification, true)}
    </article>`;
  }).join('');
  return `<section id="actions" class="card" aria-labelledby="actions-title">
    <h2 id="actions-title">Actions</h2>
    ${rows ? `<p class="subtitle">Grouped by rule, severity, finding type and inclusion in the main totals.</p>
      <div class="action-list">${rows}</div>` : '<p class="empty">No findings to turn into actions.</p>'}
  </section>`;
}

function coverageRows(report: Assessment, detail: Detail): string {
  if (report.audience === 'executive') return '';
  if (report.devices.length === 0) return '<p class="empty">No evidence was available for this assessment.</p>';
  const rows = report.devices.map((device) => {
    const ref = detail.deviceRefs.get(device.id) ?? '';
    const count = quantity(device.errors + device.warnings + device.info, 'finding');
    const linkedCount = detail.deviceFindings.has(device.id) ? findingsLink('device', ref, count) : count;
    const path = device.path === device.name ? undefined : device.path;
    const metadata = report.audience === 'internal'
      ? [path, device.vendor, device.capturedAt].filter(Boolean)
        .map((value) => `<span class="meta">${escapeHtml(value ?? '')}</span>`).join('')
      : '';
    return `<tr id="${ref}">
      <td><strong>${escapeHtml(device.name)}</strong>${metadata}</td>
      <td>${stateLabels[device.state]}${device.scope ? `<span class="meta">${scopeLabels[device.scope]}</span>` : ''}
        ${device.freshness ? `<span class="meta">${freshnessLabels[device.freshness]}</span>` : ''}</td>
      <td>${inclusion(device.included)}</td>
      <td>${linkedCount}${device.suppressed ? `<span class="meta">${device.suppressed} suppressed</span>` : ''}</td>
    </tr>`;
  }).join('');
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence coverage table">
    <table><thead><tr><th scope="col">${report.inventory ? 'Device' : 'File'}</th><th scope="col">Status</th>
      <th scope="col">Main totals</th><th scope="col">Findings</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
}

function coverage(report: Assessment, detail: Detail): string {
  const { summary: s } = report;
  return `<section id="coverage" class="card" aria-labelledby="coverage-title">
    <h2 id="coverage-title">Coverage</h2>
    <p class="subtitle">${method}</p>
    ${ruleScopeNotice(report)}
    <div class="coverage-detail">
      ${findingTotals(report)}
      ${report.inventory ? `<p>${s.requiredIncluded} of ${s.required} required devices included.</p>` : ''}
      ${report.maxAgeHours === undefined ? '' : `<p>Evidence age limit of ${quantity(report.maxAgeHours, 'hour')}.</p>`}
    </div>
    ${coverageGaps(report)}
    ${coverageRows(report, detail)}
  </section>`;
}

function option(value: string, label: string): string {
  return `<option value="${value}">${escapeHtml(label)}</option>`;
}

function filters(report: Assessment, detail: Detail): string {
  const actions = report.actions.filter((action) => detail.actionFindings.has(action.id))
    .map((action) => {
      const title = action.included ? action.title : excludedGuidance.title;
      const label = title === action.ruleId ? title : `${action.ruleId} · ${title}`;
      return option(detail.actionRefs.get(action.id) ?? '',
        `${label} · ${severityLabels[action.level]}${action.absent ? ' · Omission' : ''}`);
    }).join('');
  const devices = report.devices.filter((device) => detail.deviceFindings.has(device.id))
    .map((device) => option(detail.deviceRefs.get(device.id) ?? '', device.name)).join('');
  return `<form id="finding-filters" class="filters" hidden>
    <label>Search findings <input id="finding-search" type="search" autocomplete="off"></label>
    <label>Severity <select id="finding-severity"><option value="">All severities</option>
      ${Object.entries(severityLabels).map(([value, label]) => option(value, label)).join('')}</select></label>
    <label>Main totals <select id="finding-inclusion"><option value="">All findings</option>
      <option value="included">Included</option><option value="excluded">Excluded</option></select></label>
    <label class="action-filter">Action <select id="finding-action"><option value="">All actions</option>${actions}</select></label>
    <label class="device-filter">${report.inventory ? 'Device' : 'File'} <select id="finding-device"><option value="">All evidence</option>${devices}</select></label>
    <button id="finding-clear" type="button">Clear filters</button>
  </form>
  <p id="finding-count" role="status"></p>`;
}

function findingRow(finding: Finding, internal: boolean, detail: Detail,
  device?: Device, action?: Action): string {
  const deviceRef = detail.deviceRefs.get(finding.deviceId);
  const actionRef = detail.actionRefs.get(finding.actionId);
  const rule = actionRef
    ? `<a href="#${actionRef}">${escapeHtml(finding.ruleId)}</a>` : escapeHtml(finding.ruleId);
  const actionTitle = action?.included ? action.title : excludedGuidance.title;
  const message = internal && finding.message ? finding.message : actionTitle;
  const remediation = internal && finding.remediation
    ? `<span class="meta">${escapeHtml(finding.remediation)}</span>` : '';
  const position = internal && finding.line !== undefined
    ? `<span class="meta">Line ${finding.line}${finding.absent ? ' · omission' : ''}</span>`
    : finding.absent ? '<span class="meta">Omission</span>' : '';
  const deviceLink = deviceRef && device ? `<a href="#${deviceRef}">${escapeHtml(device.name)}</a>` : 'Unavailable';
  return `<tr data-severity="${finding.level}" data-inclusion="${finding.included ? 'included' : 'excluded'}"
    data-action="${actionRef ?? ''}" data-device="${deviceRef ?? ''}">
    <td>${severity(finding.level)}</td>
    <td>${rule}${position}</td>
    <td>${deviceLink}</td>
    <td>${escapeHtml(message)}${remediation}</td>
    <td>${inclusion(finding.included)}</td>
  </tr>`;
}

function findings(report: Assessment, detail: Detail): string {
  const devices = new Map(report.devices.map((device) => [device.id, device]));
  const actions = new Map(report.actions.map((action) => [action.id, action]));
  const rows = report.findings.map((finding) => findingRow(finding, report.audience === 'internal', detail,
    devices.get(finding.deviceId), actions.get(finding.actionId)));
  return `<section id="findings" class="card" aria-labelledby="findings-title">
    <h2 id="findings-title">Findings</h2>
    ${rows.length ? `${filters(report, detail)}
      <p id="finding-no-matches" class="empty" hidden>No findings match the current filters.</p>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Findings table">
        <table><thead><tr><th scope="col">Severity</th><th scope="col" class="rule-col">Rule</th>
          <th scope="col" class="source-col">${report.inventory ? 'Device' : 'File'}</th>
          <th scope="col" class="message-col">Finding</th>
          <th scope="col">Main totals</th></tr></thead>
          <tbody id="finding-rows">${rows.join('')}</tbody></table>
      </div>` : '<p class="empty">No individual findings were recorded.</p>'}
  </section>`;
}

export function renderHtml(report: Assessment, fleet?: FleetReport): string {
  const executive = report.audience === 'executive';
  const internal = report.audience === 'internal';
  const consistency = fleet?.audience === report.audience ? fleet : undefined;
  const detail: Detail = {
    actionRefs: new Map(report.actions.map((action, index) => [action.id, `action-${index + 1}`])),
    deviceRefs: new Map(executive ? [] : report.devices.map((device, index) => [device.id, `device-${index + 1}`])),
    actionFindings: new Set(executive ? [] : report.findings.map((finding) => finding.actionId)),
    deviceFindings: new Set(executive ? [] : report.findings.map((finding) => finding.deviceId)),
  };
  const script = [
    !executive && report.findings.length ? findingFilters : '',
    consistency ? fleetScript(consistency) : '',
  ].filter(Boolean).join('\n');
  const styles = consistency ? reportStyles + fleetStyles + combinedOverviewStyles : reportStyles;
  const policy = contentSecurityPolicy(styles, script);
  const priority = priorityActions(report.actions);
  const provenance = [
    `SentriFlow ${report.version}`,
    report.ruleCount === undefined ? '' : quantity(report.ruleCount, 'rule'),
    report.ruleHash ? `Rule set SHA-256 ${report.ruleHash}` : '',
  ].filter(Boolean).join(' · ');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<title>SentriFlow Assessment Report</title>
<style>${styles}</style>
</head>
<body>
<div class="screen-only">
  <a class="skip" href="#overview">Skip to assessment</a>
  <header class="site-header">
    <div class="frame">
      <div class="masthead">
        <div class="brand"><span class="mark" aria-hidden="true">S</span>SentriFlow</div>
        <div class="report-meta"><span class="audience">${audienceLabels[report.audience]}</span>${date(report.generatedAt)}</div>
      </div>
      <nav class="nav" aria-label="Assessment sections">
        <a href="#overview">Overview</a><a href="#actions">Actions</a><a href="#coverage">Coverage</a>
        ${executive ? '' : '<a href="#findings">Findings</a>'}
        ${consistency ? '<a href="#fleet-overview">Fleet consistency</a>' : ''}
      </nav>
    </div>
  </header>
  <main class="frame">
    <section id="overview" class="card hero" aria-labelledby="overview-title" tabindex="-1">
      <p class="hero-label">${internal ? escapeHtml(report.title) : 'Assessment overview'}</p>
      <h1 id="overview-title">${headline(report)}</h1>
      <p class="lead">${nextStep(report)}</p>
      ${ruleScopeNotice(report)}
      ${metrics(report)}
      ${findingTotals(report)}
      ${coverageGaps(report)}
      ${consistency ? fleetSnapshot(consistency) : ''}
      ${priorityList(priority, detail.actionRefs, report.inventory)}
    </section>
    ${actionList(report, detail)}
    ${coverage(report, detail)}
    ${executive ? '' : findings(report, detail)}
    ${consistency ? fleetOverview(consistency) + fleetEvidence(consistency) : ''}
  </main>
  ${internal ? `<footer class="frame">${escapeHtml(provenance)}</footer>` : ''}
</div>
${printOverview(report, priority, consistency)}
${consistency ? fleetPrint(consistency) : ''}
${script ? `<script>${script}</script>` : ''}
</body>
</html>`;
}
