import { fleetOverviewNote, type FleetSource, type FleetException, type FleetGap, type FleetReport } from './fleet';
import { hierarchyCoverageNote } from './hierarchy-coverage';
import type { Action, Assessment, Device, Finding, Level } from './model';
import { ExcelLimitError, serializeWorkbook } from './xlsx-ooxml';
import type { Cell, Row, Sheet } from './xlsx-ooxml';

const rowsPerSheet = 20_000;
const maxWorksheetRows = 1_048_576;
const headerRow = 5;
const firstDataRow = headerRow + 1;
const categoryNotice = 'Findings limited to the selected rule category.';
const severity: Record<Level, string> = {
  error: 'Error',
  warning: 'Warning',
  info: 'Info',
};
const state: Record<Device['state'], string> = {
  scanned: 'Scanned',
  partial: 'Partial',
  unsupported: 'Unsupported',
  undetected: 'Undetected',
  tooLarge: 'Over size limit',
  noStatements: 'No statements',
  error: 'Scan failed',
  missing: 'Missing',
};
const scope = {
  required: 'Required',
  optional: 'Optional',
  unexpected: 'Unexpected',
};
const freshness = {
  fresh: 'Fresh',
  stale: 'Stale',
  unknown: 'Unknown',
  future: 'Future',
};

const normalTab = '17665D';
const briefTab = '102737';

interface Column {
  label: string;
  width: number;
}

interface TableOptions<T> {
  name: string;
  subtitle: string;
  columns: readonly Column[];
  items: readonly T[];
  row: (item: T) => Row['cells'];
  empty: string;
  statusColumn?: string;
  singleSheet?: boolean;
  freezeColumns?: number;
}

interface CoverageMetric {
  label: string;
  value?: number;
  meaning: string;
}

function wholeRow(text: string, width: number, style: Row['style'], height?: number): Row {
  return { cells: [{ value: text, span: width }], style, height };
}

function jump(label: string, sheet: string, cell = 'A1'): Cell {
  return { value: label, destination: { sheet, cell } };
}

function pageName(base: string, page: number): string {
  return page === 0 ? base : `${base} ${page + 1}`;
}

function* introduction(
  title: string,
  subtitle: string,
  width: number,
  tabs: readonly string[],
  activeTab: string,
  previous?: string,
  next?: string,
): Iterable<Row> {
  yield wholeRow(title, width, 'title', 40);
  yield wholeRow(subtitle, width, 'subtitle');
  const links: Cell[] = tabs.map((tab) => tab === activeTab ? { value: tab, style: 'section' } : jump(tab, tab));
  if (previous) links.push(jump('Previous', previous));
  if (next) links.push(jump('Next', next));
  yield { cells: links, style: 'navigation', height: 25 };
  yield { cells: [], height: 8 };
}

function table<T>(options: TableOptions<T>, tabs: readonly string[]): Sheet[] {
  const { name, subtitle, columns, items, row, empty, statusColumn, singleSheet, freezeColumns } = options;
  const pageSize = singleSheet ? maxWorksheetRows - headerRow : rowsPerSheet;
  const pages = Math.max(1, Math.ceil(items.length / pageSize));
  if (singleSheet && pages > 1) {
    throw new ExcelLimitError(`The ${name} sheet exceeds the Excel limit of ${pageSize.toLocaleString('en-US')} data rows.`);
  }
  const sheets: Sheet[] = [];
  for (let page = 0; page < pages; page++) {
    const sheetName = pageName(name, page);
    const start = page * pageSize;
    const end = Math.min(start + pageSize, items.length);
    const description = pages > 1 ? `${subtitle} Page ${page + 1} of ${pages}.` : subtitle;
    function* rows(): Iterable<Row> {
      yield* introduction(sheetName, description, columns.length, tabs, sheetName,
        page > 0 ? pageName(name, page - 1) : undefined,
        page + 1 < pages ? pageName(name, page + 1) : undefined);
      yield { cells: columns.map(({ label }) => label), style: 'header', height: 30 };
      for (let index = start; index < end; index++) {
        yield { cells: row(items[index]!), style: (index - start) % 2 === 0 ? 'body' : 'stripe' };
      }
      if (end === start) yield wholeRow(empty, columns.length, 'subtitle');
    }
    sheets.push({
      name: sheetName,
      widths: columns.map(({ width }) => width),
      rows: rows(),
      tabColor: normalTab,
      freezeRows: headerRow,
      freezeColumns,
      strictText: singleSheet,
      filter: { first: headerRow, last: headerRow + end - start },
      statusValidation: statusColumn && end > start
        ? { column: statusColumn, first: firstDataRow, last: headerRow + end - start }
        : undefined,
    });
  }
  return sheets;
}

function coverageMetrics(report: Assessment): CoverageMetric[] {
  const { summary: s, inventory } = report;
  const unit = inventory ? 'Inventory entries and unexpected sources' : 'Files';
  return [
    { label: 'Total inputs', value: s.total, meaning: `${unit} represented in this assessment, including excluded evidence.` },
    { label: 'Included in totals', value: s.included, meaning: 'Complete scans that met the applicable scope and freshness requirements.' },
    { label: 'Required', value: inventory ? s.required : undefined, meaning: 'Inventory entries marked required.' },
    { label: 'Required and included', value: inventory ? s.requiredIncluded : undefined,
      meaning: 'Required inventory entries that met the inclusion requirements.' },
    { label: 'Affected', value: s.affected, meaning: 'Included scans with at least one finding.' },
    { label: 'With errors', value: s.withErrors, meaning: 'Included scans with at least one error finding.' },
    { label: 'Missing', value: inventory ? s.missing : undefined, meaning: 'Inventory entries with no matched evidence.' },
    { label: 'Unexpected', value: inventory ? s.unexpected : undefined, meaning: 'Evidence that did not match an inventory entry.' },
    { label: 'Partial', value: s.partial, meaning: 'Evidence for which the scan completed only in part.' },
    { label: 'Scan failed', value: s.failed, meaning: 'Evidence for which scanning ended in an error.' },
    { label: 'Unsupported', value: s.unsupported, meaning: 'Evidence in a platform or format unsupported by the scanner.' },
    { label: 'Undetected', value: s.undetected, meaning: 'Evidence whose platform the scanner could not detect.' },
    { label: 'Over size limit', value: s.tooLarge, meaning: 'Files that exceeded the scan size limit.' },
    { label: 'No statements', value: s.noStatements, meaning: 'Files with no configuration statements to assess.' },
    { label: 'Stale', value: s.stale, meaning: 'Evidence older than the freshness limit.' },
    { label: 'Unknown freshness', value: s.unknownFreshness, meaning: 'Evidence whose capture time could not be verified.' },
    { label: 'Future capture time', value: s.future, meaning: 'Evidence with a capture time later than the assessment time.' },
    { label: 'Excluded findings', value: s.excludedFindings, meaning: 'Findings from evidence excluded from the main totals.' },
    { label: 'Suppressions recorded', value: s.suppressed, meaning: 'Suppressed evaluations recorded across included and excluded evidence.' },
    ...(s.layoutExcluded ? [{ label:'Layout exclusions', value:s.layoutExcluded, meaning:'Paths skipped by repository layout before scanning, outside the totals.' }] : []),
    { label: 'Discovery warnings', value: s.discoveryWarnings, meaning: 'Warnings reported during discovery, counted independently of evidence.' },
  ];
}

function actionTitle(action: Action): string {
  return action.included ? action.title : 'Review excluded evidence';
}

function nextStep(action: Action): string {
  return action.included ? action.recommendation : 'Rescan with complete, current evidence before changing configuration.';
}

function verification(action: Action): string {
  return action.included ? action.verification : 'Confirm the evidence is included in the next report, then review the finding.';
}

function trackerCell(value?: string, date = false): Cell {
  return { value, style: date ? 'date' : 'edit' };
}

function actionNote(action: Action): string {
  return action.included ? 'Included' : 'Excluded – rescan';
}

function brief(
  report: Assessment,
  tabs: readonly string[],
  locations: ReadonlyMap<string, NonNullable<Cell['destination']>>,
  fleet?: FleetReport,
): Sheet {
  const { summary: s } = report;
  const unit = report.inventory ? 'inputs' : 'files';
  const coverage = report.inventory ? 'Inventory snapshot' : 'File snapshot';
  const widths = [26, 15, 34, 15, 48, 48];
  const priority = report.actions.filter((action) => action.included).slice(0, 6);
  const count = (value: number): Cell => ({ value, style: 'count' });

  function* rows(): Iterable<Row> {
    yield* introduction(report.title, `${coverage} · ${report.generatedAt}`, widths.length, tabs, 'Brief');
    if (report.categoryFiltered === true) {
      yield wholeRow(categoryNotice, widths.length, 'attention');
    }
    yield wholeRow('Coverage and included findings', widths.length, 'section', 26);
    yield { cells: ['Total inputs', count(s.total), 'Included in totals', count(s.included), 'Affected', count(s.affected)], style: 'stripe' };
    yield { cells: ['Errors', count(s.errors), 'Warnings', count(s.warnings), 'Info findings', count(s.info)] };
    yield { cells: ['With errors', count(s.withErrors), 'Excluded findings', count(s.excludedFindings), 'Suppressions recorded', count(s.suppressed)], style: 'stripe' };
    if (report.inventory) {
      yield { cells: ['Required', count(s.required), 'Required and included', count(s.requiredIncluded), 'Missing', count(s.missing)] };
    }
    if (s.layoutExcluded) yield { cells: ['Layout exclusions', count(s.layoutExcluded)] };
    if (s.discoveryWarnings !== undefined && s.discoveryWarnings > 0) {
      yield { cells: ['Discovery warnings', count(s.discoveryWarnings)] };
    }
    yield wholeRow(
      `${s.included} of ${s.total} ${unit} met the inclusion requirements. Use Coverage to review excluded evidence.`,
      widths.length, 'subtitle',
    );
    if (fleet) {
      yield { cells: [], height: 8 };
      yield {
        cells: [{ value: 'Fleet consistency', span: 4 }, { ...jump('View Fleet Summary', fleetSummaryName), span: 2, style: 'link' }],
        style: 'section', height: 26,
      };
      yield {
        cells: ['Distinct eligible devices', count(fleet.devices),
          ...(fleet.coverage ? ['Devices with requirements', count(fleet.coverage.targeted)] : ['Peer outlier devices', count(fleet.outlierDevices)]),
          'Eligible devices with evidence gaps', count(fleet.gapDevices)],
        style: 'stripe',
      };
      const policyStyle = fleet.coverage?.targeted === 0 || fleet.policyStatus === 'Incomplete' || fleet.policyStatus === 'Mismatch' ? 'attention' : 'count';
      yield {
        cells: ['Policy comparison', { value: fleet.policyStatus, span: 2, style: policyStyle },
          ...(fleet.expectedSettings ? [{ value: fleet.coverage ? 'Devices with any mismatch' : 'Devices with policy mismatches', span: 2 }, count(fleet.mismatchDevices)] : [])],
      };
      yield wholeRow(fleetOverviewNote(fleet), widths.length, 'subtitle');
    }
    yield { cells: [], height: 8 };
    yield wholeRow('Priority actions from included evidence', widths.length, 'section', 26);
    yield { cells: ['Action', 'Severity', 'Findings', 'Affected', 'Next step', 'Verify'], style: 'header', height: 28 };
    for (const [index, action] of priority.entries()) {
      yield {
        cells: [
          { value: action.title, style: 'link', destination: locations.get(action.id) },
          severity[action.level], action.count, action.affected, nextStep(action), verification(action),
        ],
        style: index % 2 === 0 ? 'body' : 'stripe',
      };
    }
    if (priority.length === 0) {
      yield wholeRow('No findings were grouped into actions from included evidence.', widths.length, 'subtitle');
    }
    if (s.excludedFindings > 0) {
      yield wholeRow('Review excluded evidence and rescan before acting on its findings.', widths.length, 'attention');
    }
  }
  return { name: 'Brief', widths, rows: rows(), tabColor: briefTab, freezeRows: 3 };
}

function actions(report: Assessment, tabs: readonly string[]): Sheet[] {
  return table({
    name: 'Actions',
    subtitle: 'Track follow-up in the shaded owner, status, due date and ticket or evidence columns. Enter due dates as YYYY-MM-DD.',
    columns: [
      { label: 'Action ID', width: 19 }, { label: 'Action', width: 37 }, { label: 'Severity', width: 13 },
      { label: 'Coverage', width: 22 }, { label: 'Findings', width: 13 }, { label: 'Affected', width: 13 },
      { label: 'Owner', width: 23 }, { label: 'Status', width: 18 }, { label: 'Due date', width: 15 },
      { label: 'Ticket or evidence', width: 26 }, { label: 'Next step', width: 56 }, { label: 'Verify', width: 52 },
      { label: 'Anchor', width: 18 }, { label: 'Rule', width: 27 },
    ],
    items: report.actions,
    row: (action) => [
      action.id, actionTitle(action), severity[action.level],
      { value: actionNote(action), style: action.included ? 'section' : 'attention' },
      action.count, action.affected, trackerCell(), trackerCell('Open'), trackerCell(undefined, true), trackerCell(),
      nextStep(action), verification(action), action.absent ? 'Omission' : 'Evidence',
      report.audience !== 'executive' || action.publicRule ? action.ruleId : undefined,
    ],
    empty: 'No actions were generated for this assessment.',
    statusColumn: 'H',
  }, tabs);
}

function findings(
  report: Assessment,
  tabs: readonly string[],
  locations: ReadonlyMap<string, NonNullable<Cell['destination']>>,
): Sheet[] {
  const internal = report.audience === 'internal';
  const deviceNames = new Map(report.devices.map((device) => [device.id, device.name]));
  return table<Finding>({
    name: 'Findings',
    subtitle: 'Select an action ID to see the recommended next step and how to verify it.',
    columns: [
      { label: 'Finding ID', width: 18 }, { label: 'Action ID', width: 18 }, { label: 'Evidence ID', width: 18 },
      { label: 'Evidence', width: 34 }, { label: 'Rule', width: 26 }, { label: 'Severity', width: 15 },
      { label: 'Anchor', width: 17 }, { label: 'Line', width: 12 }, { label: 'Coverage', width: 22 },
      ...(internal ? [{ label: 'Finding', width: 64 }, { label: 'Remediation detail', width: 58 }] : []),
    ],
    items: report.findings,
    row: (finding) => [
      finding.id,
      { value: finding.actionId, style: 'link', destination: locations.get(finding.actionId) },
      finding.deviceId, deviceNames.get(finding.deviceId), finding.ruleId, severity[finding.level],
      finding.absent ? 'Omission' : finding.line === undefined ? 'File' : 'Line',
      finding.absent ? undefined : finding.line,
      { value: finding.included ? 'Included' : 'Excluded', style: finding.included ? 'section' : 'attention' },
      ...(internal ? [finding.message, finding.remediation] : []),
    ],
    empty: 'No findings were recorded for this assessment.',
  }, tabs);
}

function coverage(report: Assessment, tabs: readonly string[]): Sheet[] {
  const internal = report.audience === 'internal';
  if (report.audience === 'executive') {
    const widths = [30, 18, 26, 24, 23];
    function* rows(): Iterable<Row> {
      yield* introduction('Coverage', 'Aggregate coverage for this assessment.', widths.length, tabs, 'Coverage');
      yield { cells: ['Measure', 'Count', { value: 'Meaning', span: 3 }], style: 'header', height: 28 };
      for (const [index, metric] of coverageMetrics(report).filter(({ value }) => value !== undefined).entries()) {
        yield {
          cells: [metric.label, { value: metric.value, style: 'count' }, { value: metric.meaning, span: 3 }],
          style: index % 2 === 0 ? 'body' : 'stripe',
        };
      }
    }
    return [{ name: 'Coverage', widths, rows: rows(), tabColor: normalTab, freezeRows: headerRow }];
  }
  return table<Device>({
    name: 'Coverage',
    subtitle: 'Coverage and finding counts for each evidence source. Brief shows the included totals.',
    columns: [
      { label: 'Evidence ID', width: 18 }, { label: 'Evidence', width: 34 }, { label: 'State', width: 18 },
      { label: 'Scope', width: 17 }, { label: 'Freshness', width: 17 }, { label: 'Coverage', width: 19 },
      { label: 'Errors', width: 13 }, { label: 'Warnings', width: 14 }, { label: 'Info', width: 12 },
      { label: 'Suppressions', width: 16 },
      ...(internal ? [{ label: 'Relative path', width: 47 }, { label: 'Platform', width: 19 }, { label: 'Captured at', width: 31 }] : []),
    ],
    items: report.devices,
    row: (device) => [
      device.id, device.name, state[device.state], device.scope && scope[device.scope],
      device.freshness && freshness[device.freshness],
      { value: device.included ? 'Included' : 'Excluded', style: device.included ? 'section' : 'attention' },
      device.errors, device.warnings, device.info, device.suppressed,
      ...(internal ? [device.path, device.vendor, device.capturedAt] : []),
    ],
    empty: 'No evidence sources were recorded for this assessment.',
  }, tabs);
}

function method(report: Assessment, tabs: readonly string[]): Sheet {
  const widths = [30, 18, 22, 23, 26, 29];
  const freshnessPolicy = report.maxAgeHours === undefined
    ? 'No freshness limit was applied.'
    : `The freshness limit was ${report.maxAgeHours} hours. Evidence outside the limit, without a known capture time or dated in the future is excluded from the main totals.`;
  const audience = { internal: 'Internal', executive: 'Executive', anonymised: 'Anonymised' }[report.audience];
  const metadata: Row['cells'][] = [
    ['Audience', { value: audience, span: 5 }],
    ['Generated at', { value: report.generatedAt, span: 5 }],
    ['Scanner version', { value: report.version, span: 5 }],
    ['Coverage unit', { value: report.inventory ? 'Inventory entries and unexpected sources' : 'Files', span: 5 }],
    ['Included evidence', { value: report.inventory
      ? 'Complete scans of required and optional inventory entries that met the freshness policy.'
      : 'Complete scans that met the freshness policy.', span: 5 }],
    ['Freshness', { value: freshnessPolicy, span: 5 }],
    ['Action grouping', { value: 'Findings are grouped by rule, severity, anchor type and inclusion in the main totals.', span: 5 }],
    ['Omissions', { value: 'An omission flags an expected setting without a source line to point to.', span: 5 }],
    ['Follow-up', { value: 'Rescan after changes to verify the action. Rescan excluded evidence before making changes based on its findings.', span: 5 }],
  ];
  if (report.ruleCount !== undefined) {
    metadata.push(['Selected rules', { value: report.ruleCount, span: 5 }]);
  }
  if (report.audience === 'internal' && report.ruleHash) {
    metadata.push(['Rule set fingerprint', { value: report.ruleHash, span: 5 }]);
  }
  function* rows(): Iterable<Row> {
    yield* introduction('Method', 'Scope, counting and follow-up for this assessment.', widths.length, tabs, 'Method');
    if (report.categoryFiltered === true) {
      yield wholeRow(categoryNotice, widths.length, 'attention');
    }
    yield { cells: ['Method', { value: 'How to read the report', span: 5 }], style: 'header', height: 28 };
    for (const [index, cells] of metadata.entries()) {
      yield { cells, style: index % 2 === 0 ? 'body' : 'stripe' };
    }
    if (report.audience !== 'executive') {
      yield { cells: [], height: 8 };
      yield { cells: ['Coverage measure', 'Count', { value: 'Meaning', span: 4 }], style: 'header', height: 28 };
      for (const [index, metric] of coverageMetrics(report).filter(({ value }) => value !== undefined).entries()) {
        yield {
          cells: [metric.label, { value: metric.value, style: 'count' }, { value: metric.meaning, span: 4 }],
          style: index % 2 === 0 ? 'body' : 'stripe',
        };
      }
    }
  }
  return { name: 'Method', widths, rows: rows(), tabColor: normalTab, freezeRows: 3 };
}

const fleetSummaryName = 'Fleet Summary';
const fleetDetailNames = ['Configuration Variants', 'Device Exceptions', 'Coverage Gaps'] as const;
const memberColumn = (fleet: FleetReport) => ({ label: fleet.hierarchyPolicy ? 'Policy member' : 'Peer group', width: 26 });
const peerOnly = <T>(fleet: FleetReport, ...cells: T[]): T[] => fleet.hierarchyPolicy ? [] : cells;
const settingColumn = { label: 'Setting', width: 25 };
const observedColumn = { label: 'Observed setting', width: 44 };
const majorityColumn = { label: 'Majority setting', width: 44 };
const expectedColumn = { label: 'Expected setting', width: 44 };
const deviceColumn = { label: 'Device', width: 28 };
const fileColumn = { label: 'Source file', width: 38 };
const lineColumn = { label: 'Source lines', width: 23 };
const evidenceStatus = (fleet: FleetReport) => ({ label: fleet.hierarchyPolicy ? 'Evidence' : 'Peer status', width: 23 });
const policyStatusColumn = { label: 'Policy status', width: 24 };

function rate(numerator: number | undefined, denominator: number): Cell {
  return { value: numerator === undefined || denominator === 0 ? undefined : numerator / denominator, style: 'rate' };
}

function fleetSummary(fleet: FleetReport, tabs: readonly string[]): Sheet {
  const detailed = fleet.audience !== 'executive';
  const columns = [
    memberColumn(fleet), settingColumn,
    { label: 'Eligible devices', width: 20 }, { label: 'Comparable', width: 19 },
    { label: 'Unassessed', width: 19 }, evidenceStatus(fleet),
    ...peerOnly(fleet, { label: 'Majority devices', width: 21 }, { label: 'Majority share', width: 20 }, { label: 'Peer outliers', width: 19 }),
    { label: 'Policy matches', width: 21 },
    { label: 'Policy mismatches', width: 23 }, { label: 'Policy match rate', width: 23 }, { label: 'Devices with gaps', width: 23 },
    ...(fleet.groupScopedPolicy ? [{ label: 'Expectation source', width: 22 }] : []),
    ...(fleet.hierarchyNote ? [{ label: 'Enforced', width: 16 }] : []),
    ...(detailed ? [fleet.hierarchyPolicy ? observedColumn : majorityColumn, expectedColumn] : []),
  ];
  const widths = columns.map(({ width }) => width);
  const count = (value: number | string): Cell => ({ value, style: 'count' });
  const summaryHeaderRow = 10 + (fleet.layoutExcluded ? 1 : 0) + (fleet.hierarchyNote ? 1 : 0);
  if (fleet.summary.length > maxWorksheetRows - summaryHeaderRow) {
    throw new ExcelLimitError(`The ${fleetSummaryName} sheet exceeds the Excel row limit.`);
  }

  function* rows(): Iterable<Row> {
    yield* introduction(fleetSummaryName, `Configuration consistency · ${fleet.audience} · ${fleet.generatedAt}`,
      widths.length, tabs, fleetSummaryName);
    const coverage = fleet.coverage;
    const note = coverage ? hierarchyCoverageNote(coverage)
      : 'Compare at least three peers. Weak majority below 80%, high from 80%, strong from 95%, unanimous at 100%. Verify observed differences against the intended design.';
    yield wholeRow(note, widths.length, coverage?.targeted === 0 ? 'attention' : 'subtitle');
    yield {
      cells: [...(coverage ? ['Policy members', count(coverage.members)] : ['Peer groups', count(fleet.groups)]),
        'Eligible devices', count(fleet.devices), 'Excluded captures', count(fleet.excluded),
        'Skipped captures', count(fleet.skipped)],
      style: 'stripe',
    };
    yield {
      cells: ['Discovery warnings', count(fleet.discoveryWarnings),
        fleet.hierarchyPolicy ? 'Device settings' : fleet.groupScopedPolicy ? 'Group-level expectations' : 'Expected settings', count(fleet.expectedSettings),
        'Policy result', count(fleet.policyStatus), ...(coverage ? ['Targeted devices', count(coverage.targeted)] : fleet.grouping ? ['Grouped by', count(fleet.grouping)] : [])],
    };
    yield {
      cells: coverage
        ? ['Matched devices', count(coverage.matched), 'Mismatched devices', count(coverage.mismatched),
          'Unassessed devices', count(coverage.unassessed), 'Unchecked devices', count(coverage.unchecked)]
        : ['Peer outlier devices', count(fleet.outlierDevices), 'Policy mismatch devices',
          count(fleet.expectedSettings === 0 ? '—' : fleet.mismatchDevices), 'Eligible devices with gaps', count(fleet.gapDevices)],
      style: 'stripe',
    };
    if (fleet.layoutExcluded) yield {cells:['Layout exclusions', count(fleet.layoutExcluded),
      {value:'Paths skipped before scanning, outside capture totals.', span:widths.length - 2}]};
    if (fleet.hierarchyNote) yield wholeRow(fleet.hierarchyNote, widths.length, 'subtitle');
    yield wholeRow(fleet.hierarchyPolicy ? 'Device requirements and evidence' : 'Agreement by peer group and setting', widths.length, 'section', 26);
    yield { cells: columns.map(({ label }) => label), style: 'header', height: 30 };
    for (const [index, item] of fleet.summary.entries()) {
      const enforced = item.expectationSource === undefined ? undefined : item.enforced ? 'Yes' : 'No';
      yield {
        cells: [item.group, item.setting, item.devices, item.compared, item.unassessed, item.status,
          ...peerOnly<number | Cell | undefined>(fleet, item.majorityCount, rate(item.majorityCount, item.compared), item.outliers),
          item.matches, item.mismatches,
          rate(item.matches, item.compared), item.gapDevices,
          ...(fleet.groupScopedPolicy ? [item.expectationSource] : []),
          ...(fleet.hierarchyNote ? [enforced] : []),
          ...(detailed ? [fleet.hierarchyPolicy ? item.observed : item.majority, item.expected] : [])],
        style: index % 2 === 0 ? 'body' : 'stripe',
      };
    }
    if (!fleet.summary.length) {
      yield wholeRow(fleet.hierarchyPolicy ? 'No eligible devices were available.' : 'No eligible peer groups were available for comparison.', widths.length, 'subtitle');
    }
  }

  return {
    name: fleetSummaryName, widths, rows: rows(), tabColor: briefTab,
    freezeRows: summaryHeaderRow, freezeColumns: 2, strictText: true,
    filter: { first: summaryHeaderRow, last: summaryHeaderRow + fleet.summary.length },
  };
}

function sourceLines(lines: string): string | number | undefined {
  if (!lines) return undefined;
  const single = Number(lines);
  return /^\d+$/.test(lines) && Number.isSafeInteger(single) ? single : lines;
}

function evidenceColumns(fleet: FleetReport): Column[] {
  if (fleet.audience !== 'internal') return [deviceColumn, lineColumn];
  return [deviceColumn, fileColumn, lineColumn, ...(fleet.hasInventory ? [{ label: 'Inventory ID', width: 28 }] : [])];
}

function evidenceCells(item: FleetSource, fleet: FleetReport): Row['cells'] {
  if (fleet.audience !== 'internal') return [item.device, sourceLines(item.lines)];
  return [item.device, item.file, sourceLines(item.lines), ...(fleet.hasInventory ? [item.inventoryId] : [])];
}

function fleetVariants(fleet: FleetReport, tabs: readonly string[]): Sheet {
  const [name] = fleetDetailNames;
  const columns = [memberColumn(fleet), settingColumn, { label: 'Variant', width: 24 }, { label: 'Devices', width: 19 },
    { label: 'Comparable', width: 19 }, { label: 'Variant share', width: 20 }, evidenceStatus(fleet),
    policyStatusColumn, observedColumn, expectedColumn, ...evidenceColumns(fleet)];
  const members = fleet.variants.reduce((total, variant) => total + (variant.members?.length ?? 0), 0);
  const lastRow = headerRow + fleet.variants.length + members;
  if (lastRow > maxWorksheetRows) throw new ExcelLimitError(`The ${name} sheet exceeds the Excel row limit.`);
  const subtitle = members > 0
    ? 'Select + beside a variant to see its devices and source lines. Device counts use comparable observations.'
    : 'Every observed configuration variant within each peer group and setting. Device counts use comparable observations.';

  function* rows(): Iterable<Row> {
    yield* introduction(name, subtitle, columns.length, tabs, name);
    yield { cells: columns.map(({ label }) => label), style: 'header', height: 30 };
    for (const [index, item] of fleet.variants.entries()) {
      const identity = [item.group, item.setting, item.variant];
      yield {
        cells: [...identity, item.count, item.compared, rate(item.count, item.compared), item.peerStatus, item.policyStatus,
          item.observed, item.expected],
        style: index % 2 === 0 ? 'body' : 'stripe',
        outline: item.members?.length ? 'collapsed' : undefined,
      };
      for (const member of item.members ?? []) {
        yield {
          cells: [...identity, undefined, undefined, undefined, undefined, undefined, item.observed, undefined,
            ...evidenceCells(member, fleet)],
          style: 'subtitle',
          outline: 'detail',
        };
      }
    }
    if (!fleet.variants.length) yield wholeRow('No comparable observations were available.', columns.length, 'subtitle');
  }

  return {
    name, widths: columns.map(({ width }) => width), rows: rows(), tabColor: normalTab,
    freezeRows: headerRow, freezeColumns: 2, strictText: true, outlineAbove: members > 0,
    filter: { first: headerRow, last: lastRow },
  };
}

function fleetSheets(fleet: FleetReport, assessment = false): Sheet[] {
  const detailed = fleet.audience !== 'executive';
  const tabs = [fleetSummaryName, ...(detailed ? fleetDetailNames : []), ...(assessment ? ['Brief'] : [])];
  const summary = fleetSummary(fleet, tabs);
  if (!detailed) return [summary];
  const [, exceptionsName, gapsName] = fleetDetailNames;

  return [
    summary,
    fleetVariants(fleet, tabs),
    ...table<FleetException>({
      name: exceptionsName,
      subtitle: fleet.hierarchyPolicy ? 'Review differences between device settings and effective policy requirements.'
        : 'Devices with a peer outlier or a policy mismatch. Review both statuses when evaluating a difference.',
      columns: [memberColumn(fleet), settingColumn, ...evidenceColumns(fleet), evidenceStatus(fleet), policyStatusColumn,
        observedColumn, ...peerOnly(fleet, majorityColumn), expectedColumn],
      items: fleet.exceptions,
      row: (item) => [item.group, item.setting, ...evidenceCells(item, fleet), item.peerStatus, item.policyStatus,
        item.observed, ...peerOnly(fleet, item.majority), item.expected],
      empty: fleet.hierarchyPolicy ? 'No policy mismatches were recorded.' : 'No peer outliers or policy mismatches were recorded.',
      singleSheet: true,
      freezeColumns: 3,
    }, tabs),
    ...table<FleetGap>({
      name: gapsName,
      subtitle: 'Excluded captures, unassessed settings and evidence gaps. Fleet Summary includes skipped capture totals.',
      columns: [memberColumn(fleet), settingColumn, ...evidenceColumns(fleet), { label: 'Gap', width: 27 }, { label: 'Reason', width: 62 }],
      items: fleet.gaps,
      row: (item) => [item.group, item.setting, ...evidenceCells(item, fleet), item.kind, item.reason],
      empty: 'No device-level coverage gaps were recorded.',
      singleSheet: true,
      freezeColumns: 3,
    }, tabs),
  ];
}

export function renderFleetXlsx(fleet: FleetReport): Uint8Array {
  return serializeWorkbook(fleetSheets(fleet));
}

export function renderXlsx(report: Assessment, fleet?: FleetReport): Uint8Array {
  if (fleet && fleet.audience !== report.audience) throw new Error('The assessment and fleet workbook audiences must match.');
  const details = report.audience !== 'executive';
  const tabs = ['Brief', 'Actions', ...(details ? ['Findings'] : []), 'Coverage', 'Method'];
  const briefTabs = fleet ? [...tabs, fleetSummaryName] : tabs;
  const actionLocations = new Map(report.actions.map((action, index) => [
    action.id, { sheet: pageName('Actions', Math.floor(index / rowsPerSheet)), cell: `A${firstDataRow + index % rowsPerSheet}` },
  ]));
  return serializeWorkbook([
    brief(report, briefTabs, actionLocations, fleet),
    ...actions(report, tabs),
    ...(details ? findings(report, tabs, actionLocations) : []),
    ...coverage(report, tabs),
    method(report, tabs),
    ...(fleet ? fleetSheets(fleet, true) : []),
  ]);
}
