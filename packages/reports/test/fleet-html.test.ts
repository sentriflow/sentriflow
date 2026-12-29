import { createHash } from 'node:crypto';
import { describe, expect, test } from 'bun:test';
import { analyzeConsistency } from '../../core/src/consistency/analyze';
import type { ConsistencyDevice, ConsistencyProfile } from '../../core/src/consistency/types';
import { buildFleetReport } from '../src/fleet';
import { renderFleetHtml } from '../src/fleet-html';
import { renderHtml } from '../src/html';
import { buildAssessment } from '../src/model';

const generatedAt = '2026-12-15T10:02:00.000Z';
const injection = '</td><script>alert("fleet")</script>&';
const primaryNtp = '192.0.2.11';
const alternateNtp = '192.0.2.22';

function profile(ntp: string): ConsistencyProfile {
  return {
    ntp: { values: [ntp], lines: [3] },
    dns: { values: [], lines: [] },
    syslog: null,
    aaa: { values: [], lines: [] },
    managementAcl: { values: ['vty 0-4 ipv4 staff-access'], lines: [12] },
    issues: { syslog: { reason: `Unrecognised capture ${injection}`, lines: [6, 8] } },
  };
}

const sample = analyzeConsistency([
  { deviceId: `east-${injection}`, group: 'private-group', vendor: 'cisco-ios', profile: profile(primaryNtp) },
  { deviceId: 'edge-two', group: 'private-group', vendor: 'cisco-ios', profile: {
    ...profile(primaryNtp),
    managementAcl: { values: [], lines: [] },
    vtyIssues: [{ kind: 'missing', range: '0-4', reason: 'VTY 0-4 has no inbound ACL.', lines: [12] }],
  } },
  { deviceId: 'edge-three', group: 'private-group', vendor: 'cisco-ios', profile: {
    ...profile(alternateNtp),
    vtyIssues: [{ kind: 'undefined', range: '0-4', acl: 'staff-access', reason: 'The ACL staff-access is absent.', lines: [12] }],
  } },
  { deviceId: 'edge-old', excluded: 'capture is stale' },
]);

const fleetInput = {
  report: sample,
  expected: { ntp: [primaryNtp] },
  generatedAt,
  skipped: 5,
  discoveryWarnings: 1,
};

const assessmentInput = {
  generatedAt,
  title: 'Fixture assessment',
  version: '1.0.0',
  files: [{ name: 'fixture', state: 'scanned' as const, results: [] }],
};

function assertHashed(html: string, tag: 'script' | 'style') {
  const content = html.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`))?.[1];
  expect(content).toBeDefined();
  expect(html).toContain(`${tag}-src 'sha256-${createHash('sha256').update(content ?? '').digest('base64')}'`);
}

describe('offline fleet consistency HTML', () => {
  test('keeps peer agreement, policy, evidence and coverage distinct in the standalone report', () => {
    const html = renderFleetHtml(buildFleetReport({ ...fleetInput, audience: 'internal' }));
    expect(html).toContain('SentriFlow Fleet Consistency Report');
    expect(html).toContain('Review policy mismatches');
    expect(html).toContain('Incomplete');
    expect(html).toContain('2 / 3 (66.7%) agree · 1 outlier');
    expect(html).toContain('2 / 3 (66.7%) match · 1 mismatch');
    expect(html).toContain('1 device excluded · 5 captures skipped · 1 discovery warning');
    expect(html).toContain('Observed variants');
    expect(html).toContain('Peer and policy exceptions');
    expect(html).toContain('Evidence gaps and exclusions');
    for (const signal of ['Missing inbound ACL', 'Undefined ACL', 'No explicit setting', 'Unassessed', 'Excluded']) {
      expect(html).toContain(signal);
    }
    expect(html).toContain('Source lines 6, 8');
    expect(html).toContain('&lt;/td&gt;&lt;script&gt;alert(&quot;fleet&quot;)&lt;/script&gt;&amp;');
    expect(html).not.toContain(injection);
    expect(html).not.toContain('id="print-overview"');
    expect(html).not.toContain('id="findings"');
    expect(html).toContain("script-src 'none'");
    assertHashed(html, 'style');

    const printed = html.match(/<article id="fleet-print"[\s\S]*?<\/article>/)?.[0] ?? '';
    expect(printed).toContain('SentriFlow Fleet Consistency Overview · Internal');
    expect(printed).toContain('Policy matches');
    expect(printed).toContain('NTP servers');
    expect(printed).toContain('2 / 3 (66.7%) agree');
    expect(printed).toContain('Absent settings count as comparable.');
    for (const restricted of ['private-group', primaryNtp, 'edge-three', 'staff-access', '&lt;script&gt;']) {
      expect(printed).not.toContain(restricted);
    }
  });

  test('suppresses technical detail and observed values in an executive report', () => {
    const internal = buildFleetReport({ ...fleetInput, audience: 'internal' });
    const executive = buildFleetReport({ ...fleetInput, audience: 'executive' });
    const html = renderHtml(buildAssessment({ ...assessmentInput, audience: 'executive' }), {
      ...executive,
      variants: internal.variants, gaps: internal.gaps, exceptions: internal.exceptions,
      summary: executive.summary.map((row) => ({ ...row, expected: primaryNtp, majority: primaryNtp })),
    });
    expect(html).toContain('id="overview"');
    expect(html).toContain('id="fleet-overview"');
    expect(html).toContain('2 / 3 (66.7%) match · 1 mismatch');
    expect(html).toContain("script-src 'none'");
    for (const restricted of ['id="fleet-evidence"', 'private-group', primaryNtp, alternateNtp, 'edge-three', 'staff-access']) {
      expect(html).not.toContain(restricted);
    }
    expect(renderHtml(buildAssessment({ ...assessmentInput, audience: 'executive' }), internal))
      .not.toContain('id="fleet-overview"');
  });

  test('keeps anonymised detail labels without internal device, group or configuration text', () => {
    const html = renderFleetHtml(buildFleetReport({ ...fleetInput, audience: 'anonymised' }));
    expect(html).toContain('Group 1');
    expect(html).toMatch(/>F\d+</);
    expect(html).toMatch(/>Set \d+</);
    expect(html).toContain('A referenced ACL is absent from the capture.');
    for (const restricted of ['private-group', primaryNtp, 'edge-three', 'staff-access', '&lt;script&gt;']) {
      expect(html).not.toContain(restricted);
    }
  });

  test('keeps all device evidence searchable on a 404-device fleet', () => {
    const captures: ConsistencyDevice[] = Array.from({ length: 404 }, (_, index) => ({
      deviceId: 'fleet-' + String(index + 1).padStart(3, '0'),
      vendor: 'cisco-ios',
      profile: profile(alternateNtp),
    }));
    const fleet = buildFleetReport({ ...fleetInput, audience: 'internal', report: analyzeConsistency(captures) });
    const assessment = buildAssessment({ ...assessmentInput, files: [{ name: 'fixture', state: 'scanned', results: [
      { ruleId: 'NET-SVC-002', level: 'info', passed: false, message: 'An assessment finding' },
    ] }] });
    const html = renderHtml(assessment, fleet);
    const rows = html.match(/<tbody id="fleet-exceptions-rows">([\s\S]*?)<\/tbody>/)?.[1] ?? '';
    expect(rows.match(/<tr>/g)).toHaveLength(404);
    expect(rows).toContain('fleet-404');
    expect(html).toContain('404 / 404 (100%) agree');
    expect(html).toContain('0 / 404 (0%) match · 404 mismatches');
    expect(html).toContain('data-fleet-filter hidden');
    expect(html).toContain('finding-filters');
    expect(html).toContain('href="#fleet-overview">Fleet consistency');
    expect(html.match(/<script>/g)).toHaveLength(1);
    expect(html).not.toMatch(/<(?:script|link)\b[^>]+(?:src|href)=/);
    assertHashed(html, 'style');
    assertHashed(html, 'script');
  });

  test('shows a policy with zero comparable devices without an agreement percentage', () => {
    const fleet = buildFleetReport({ ...fleetInput, audience: 'executive', report: analyzeConsistency([
      { deviceId: 'edge-old', excluded: 'capture is stale' },
    ]) });
    const summary = fleet.summary.length ? fleet.summary : [{
      group: 'Group 1', setting: 'NTP servers', devices: 0, compared: 0, unassessed: 0,
      status: 'Insufficient evidence', outliers: 0, expected: 'Configured', matches: 0,
      mismatches: 0, gapDevices: 0,
    }];
    const html = renderFleetHtml({ ...fleet, summary });
    expect(html).toContain('No eligible devices to compare');
    expect(html).toContain('0 / 0 · no comparable devices');
    expect(html).not.toContain('0 / 0 (');
    expect(html).not.toContain('Configured');
  });

  test('retains searchable device membership on both sides of a large tie', () => {
    const captures: ConsistencyDevice[] = Array.from({ length: 404 }, (_, index) => ({
      deviceId: 'dns-' + String(index + 1).padStart(3, '0'),
      vendor: 'cisco-ios',
      profile: { ...profile(primaryNtp), dns: { values: [index < 202 ? '192.0.2.1' : '192.0.2.2'], lines: [17] } },
    }));
    const fleet = buildFleetReport({ ...fleetInput, audience: 'internal', report: analyzeConsistency(captures),
      hostnames: new Map([['dns-404', 'dns-404']]),
      paths: new Map([['dns-404', 'configs/edge-404.cfg']]),
    });
    const html = renderFleetHtml(fleet);
    const variants = html.match(/<tbody id="fleet-variants-rows">([\s\S]*?)<\/tbody>/)?.[1] ?? '';
    const dnsRows = variants.match(/<tr><th scope="row">DNS servers[\s\S]*?<\/tr>/g) ?? [];
    expect(fleet.variants.length).toBeLessThan(16);
    expect(dnsRows).toHaveLength(2);
    for (const row of dnsRows) {
      expect(row.match(/<li>/g)).toHaveLength(202);
      expect(row).toContain('No majority');
      expect(row).toContain('Source line 17');
      expect(row).toContain('<details class="fleet-members" data-fleet-members>');
    }
    expect(dnsRows.find((row) => row.includes('dns-404'))).toContain('configs/edge-404.cfg');
    expect(html).toContain('Search variants or devices');
    assertHashed(html, 'script');
  });
});
