import { describe, expect, test } from 'bun:test';
import { strFromU8, unzipSync } from 'fflate/browser';
import { analyzeConsistency } from '../../core/src/consistency/analyze';
import { analyzePeerPolicy, parsePeerPolicy } from '../../core/src/consistency/peer-policy';
import { buildFleetReport } from '../src/fleet';
import { renderFleetHtml, renderHtml } from '../src/html';
import { buildAssessment } from '../src/model';
import { renderFleetXlsx, renderXlsx } from '../src/xlsx';

const generatedAt = '2026-12-15T10:02:00.000Z';
const primary = '192.0.2.11';
const alternate = '192.0.2.22';
const assessment = buildAssessment({
  generatedAt, version: '0.4.1', audience: 'executive',
  files: [{ name: 'private-assessment.cfg', state: 'scanned', results: [
    { ruleId: 'NET-SVC-002', level: 'error', passed: false, message: 'Private finding' },
  ] }],
});

const fleetInput = {
  generatedAt,
  audience: 'executive' as const,
  report: analyzeConsistency([primary, primary, alternate, null].map((server, index) => ({
    deviceId: `private-capture-${index}`, vendor: 'cisco-ios', group: 'private-group',
    profile: {
      ntp: server ? { values: [server], lines: [3] } : null,
      dns: server ? { values: [server], lines: [4] } : null,
      syslog: { values: ['192.0.2.50'], lines: [5] },
      aaa: { values: ['local'], lines: [6] },
      managementAcl: { values: ['vty 0-4 ipv4 staff-access'], lines: [7] },
    },
  }))),
};
const fleet = buildFleetReport({ ...fleetInput, expected: { ntp: [primary], dns: [primary] } });

function overviews(html: string) {
  return {
    screen: html.match(/<section id="overview"[\s\S]*?<\/section>/)?.[0] ?? '',
    print: html.match(/<article id="print-overview"[\s\S]*?<\/article>/)?.[0] ?? '',
  };
}

function workbook(bytes: Uint8Array) {
  const parts = unzipSync(bytes);
  const xml = (path: string) => strFromU8(parts[path]!);
  return {
    names: Array.from(xml('xl/workbook.xml').matchAll(/<sheet name="([^"]+)"/g), ([, name]) => name),
    firstSheet: xml('xl/worksheets/sheet1.xml'),
    contents: Object.values(parts).map((file) => strFromU8(file)).join('\n'),
  };
}

describe('combined assessment overview', () => {
  test('only adds the fleet summary when both reports are supplied', () => {
    const { screen, print } = overviews(renderHtml(assessment));
    for (const overview of [screen, print]) {
      expect(overview).toContain('1 file needs priority review');
      expect(overview).toContain('1 included finding');
      expect(overview).not.toContain('Fleet consistency');
    }
    const { names, firstSheet } = workbook(renderXlsx(assessment));
    expect(names).toEqual(['Brief', 'Actions', 'Coverage', 'Method']);
    expect(firstSheet).toContain('Coverage and included findings');
    expect(firstSheet).not.toContain('Fleet consistency');
    expect(renderFleetHtml(fleet)).not.toContain('fleet-snapshot');
    expect(workbook(renderFleetXlsx(fleet)).names).toEqual(['Fleet Summary']);
  });

  test('shows separate aggregate fleet counts and incomplete policy on screen, in print and in the Brief', () => {
    const html = renderHtml(assessment, fleet);
    const { screen, print } = overviews(html);
    for (const overview of [screen, print]) {
      expect(overview).toContain('1 file needs priority review');
      expect(overview).toContain('1 included finding');
      expect(overview).toContain('2 policy checks could not be assessed. Review fleet coverage.');
      expect(overview).toContain('Fleet counts are separate from rule assessment totals.');
      expect(overview).toContain('<dt>Distinct eligible devices</dt><dd>4</dd>');
      expect(overview).toContain('<dt>Peer outlier devices</dt><dd>1</dd>');
      expect(overview).toContain('<dt>Devices with policy mismatches</dt><dd>1</dd>');
      expect(overview).toContain('<dt>Eligible devices with evidence gaps</dt><dd>1</dd>');
      expect(overview).toContain('<strong>Policy comparison</strong> <span class="badge warning">Incomplete</span>');
    }
    expect(screen).toContain('<a href="#fleet-overview">View fleet overview</a>');
    expect(print).toContain('<a href="#fleet-print">View fleet overview</a>');

    const { names, firstSheet, contents } = workbook(renderXlsx(assessment, fleet));
    expect(names).toEqual(['Brief', 'Actions', 'Coverage', 'Method', 'Fleet Summary']);
    const fleetCounts = firstSheet.match(/<row\b[^>]*>(?:(?!<\/row>).)*Distinct eligible devices.*?<\/row>/)?.[0];
    expect(fleetCounts).toMatch(/r="B\d+"[^>]*t="n"><v>4<\/v>/);
    expect(fleetCounts).toMatch(/Peer outlier devices.*r="D\d+"[^>]*t="n"><v>1<\/v>/);
    expect(fleetCounts).toMatch(/Eligible devices with evidence gaps.*r="F\d+"[^>]*t="n"><v>1<\/v>/);
    expect(firstSheet).toMatch(/Policy comparison.*>Incomplete<.*Devices with policy mismatches.*r="F\d+"[^>]*t="n"><v>1<\/v>/);
    expect(firstSheet).toContain('2 policy checks could not be assessed. Review fleet coverage.');
    expect(firstSheet).toContain('Fleet counts are separate from rule assessment totals.');
    expect(firstSheet).toMatch(/View Fleet Summary.*<hyperlink ref="E\d+" location="'Fleet Summary'!A1"/);
    expect(firstSheet).toContain("location=\"'Actions'!A6\"");
    for (const exported of [html, contents]) {
      expect(exported).not.toMatch(/private-capture|private-group|private-assessment|Private finding/);
      expect(exported).not.toContain(primary);
      expect(exported).not.toContain(alternate);
    }
  });

  test('explains overlapping findings when the fleet counts a mismatching device as unassessed', () => {
    const member = { vendor: 'cisco-ios', site: 'private-campus', role: 'access', path: 'private-switch.cfg' };
    const peerPolicy = parsePeerPolicy(JSON.stringify({
      version: 3, members: [member], rules: [{ expected: { ntp: [primary], dns: [primary] } }],
    }));
    const report = analyzePeerPolicy([{
      ...member, deviceId: member.path,
      profile: { ntp: { values: [alternate], lines: [3] }, dns: null, syslog: null, aaa: null, managementAcl: null },
    }], peerPolicy);
    const result = buildFleetReport({ generatedAt, audience: 'executive', report, peerPolicy });
    expect(result).toMatchObject({ mismatchDevices: 1, coverage: { mismatched: 0, unassessed: 1 } });
    const { screen, print } = overviews(renderHtml(assessment, result));
    const { firstSheet } = workbook(renderXlsx(assessment, result));
    const summary = workbook(renderFleetXlsx(result)).firstSheet;
    for (const output of [screen, print, firstSheet, summary]) {
      expect(output).toContain('counts as unassessed in fleet totals');
      expect(output).not.toMatch(/private-switch|private-campus/);
    }
    expect(screen).toContain('<dt>Devices with any mismatch</dt><dd>1</dd>');
    expect(firstSheet).toMatch(/Devices with any mismatch.*r="F\d+"[^>]*t="n"><v>1<\/v>/);
    expect(summary).toMatch(/Mismatched devices.*r="D8"[^>]*t="n"><v>0<\/v>.*Unassessed devices.*r="F8"[^>]*t="n"><v>1<\/v>/);
  });

  test('keeps peer outliers visible when no policy is configured', () => {
    const fleetWithoutPolicy = buildFleetReport(fleetInput);
    const { screen, print } = overviews(renderHtml(assessment, fleetWithoutPolicy));
    const { firstSheet } = workbook(renderXlsx(assessment, fleetWithoutPolicy));
    for (const overview of [screen, print, firstSheet]) {
      expect(overview).toContain('Peer outlier devices');
      expect(overview).toContain('No expectations');
      expect(overview).not.toContain('Devices with policy mismatches');
    }
  });
});
