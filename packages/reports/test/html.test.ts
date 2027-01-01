import { createHash } from 'node:crypto';
import { describe, expect, test } from 'bun:test';
import { renderHtml } from '../src/html';
import { buildAssessment } from '../src/model';
import type { ReportInput } from '../src/model';

const privateText = '</script><img src=x onerror="alert(1)">&';
const privateRule = 'DISTRICT-CUSTOM-010';
const reportInput: ReportInput = {
  generatedAt: '2026-12-15T10:02:00.000Z',
  version: '1.0.0',
  title: privateText,
  inventory: true,
  maxAgeHours: 24,
  ruleCount: 3,
  ruleHash: 'internal-rule-hash',
  discoveryWarnings: 2,
  trustedRuleIds: new Set(['NET-SVC-002']),
  guidance: () => ({ title: privateText, remediation: 'Internal action instructions' }),
  files: [
    {
      name: 'edge-1', vendor: 'edge-platform', capturedAt: 'internal-capture-stamp', path: 'private/edge-1.cfg',
      state: 'scanned', scope: 'required', freshness: 'fresh', suppressed: 3,
      results: [
        { passed: false, ruleId: 'NET-SVC-002', message: 'Review source routing', level: 'info', absent: true, loc: { startLine: 0 } },
        { passed: false, ruleId: privateRule, message: privateText, level: 'warning', remediation: 'Internal finding instructions' },
      ],
    },
    {
      name: 'edge-2', state: 'scanned', scope: 'optional', freshness: 'fresh',
      results: [{ passed: false, ruleId: privateRule, message: privateText, level: 'warning' }],
    },
    {
      name: 'edge-3', state: 'partial', scope: 'required', freshness: 'stale',
      results: [{ passed: false, ruleId: privateRule, message: 'Partial result', level: 'warning' }],
    },
    { name: 'edge-4', state: 'missing', scope: 'required', results: [] },
  ],
};

describe('offline assessment HTML', () => {
  test('escapes input, hashes inline code and cross-links the detail tables', () => {
    const html = renderHtml(buildAssessment(reportInput));
    expect(html).toContain('2 devices need priority review');
    expect(html).toContain('2 discovery warnings');
    expect(html).toContain('1 missing · 1 partial · 1 stale');
    expect(html).toContain('Review excluded evidence');
    expect(html).toContain('&lt;/script&gt;&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;');
    expect(html).not.toContain(privateText);
    expect(html).not.toContain('<img');
    expect(html).toContain('default-src \'none\'');
    expect(html).not.toMatch(/<(?:script|link)\b[^>]+(?:src|href)=/);

    for (const tag of ['style', 'script']) {
      const content = html.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`))?.[1];
      expect(content).toBeDefined();
      const hash = createHash('sha256').update(content ?? '').digest('base64');
      expect(html).toContain(`${tag}-src 'sha256-${hash}'`);
    }

    expect(html).toContain('href="#findings" data-filter-action="action-1"');
    expect(html).toContain('href="#findings" data-filter-device="device-1"');
    expect(html).toContain('data-action="action-1" data-device="device-1"');
    expect(html).toContain(`href="#action-1">${privateRule}</a>`);
    expect(html).toContain('href="#device-1">edge-1</a>');
    expect(html).toContain('Line 1 · omission');
  });

  test('puts the rule ID first in long action choices and avoids duplicate IDs without guidance', () => {
    const html = renderHtml(buildAssessment({
      generatedAt: reportInput.generatedAt, version: reportInput.version, trustedRuleIds: new Set(['CISCO-DATA-001']),
      files: [{
        name: 'west/access/switch.cfg', state: 'scanned', results: [
          { passed: false, ruleId: 'CISCO-DATA-001', level: 'warning', message: 'Review WAN interface' },
          { passed: false, ruleId: privateRule, level: 'info', message: 'Review custom rule', absent: true },
        ],
      }],
    }));
    const actions = html.match(/<select id="finding-action">([\s\S]*?)<\/select>/)?.[1] ?? '';
    expect(actions).toContain('>CISCO-DATA-001 · Interfaces described as WAN');
    expect(actions).toContain(`>${privateRule} · Info · Omission</option>`);
  });

  test('prints aggregate totals and public guidance without internal metadata', () => {
    const html = renderHtml(buildAssessment(reportInput));
    const printed = html.match(/<article id="print-overview"[\s\S]*?<\/article>/)?.[0] ?? '';
    expect(printed).toContain('2 devices need priority review');
    expect(printed).toContain('2 discovery warnings');
    expect(printed).toContain('1 missing · 1 partial · 1 stale');
    expect(printed).toContain('Verify the IP source routing default');
    expect(printed).toContain('Review a private rule finding');
    expect(printed).toContain('Warning · 2 devices · 2 findings');
    expect(printed).toContain('Info · 1 device · 1 finding');
    for (const value of [privateRule, 'onerror', 'internal-rule-hash', 'internal-capture-stamp', 'private/', 'edge-1',
      '2026', '1.0.0', 'Internal action instructions', 'Internal finding instructions']) {
      expect(printed).not.toContain(value);
    }
    expect(html).toContain('@page { size: A4 portrait');
  });

  test('shows included severity totals and the separate excluded count in both overviews for every audience', () => {
    for (const audience of ['internal', 'anonymised', 'executive'] as const) {
      const html = renderHtml(buildAssessment({ ...reportInput, audience }));
      const overview = html.match(/<section id="overview"[\s\S]*?<\/section>/)?.[0] ?? '';
      const printed = html.match(/<article id="print-overview"[\s\S]*?<\/article>/)?.[0] ?? '';
      for (const view of [overview, printed]) {
        expect(view).toContain('<strong>3 included findings</strong>');
        expect(view).toContain('0 errors · 2 warnings · 1 info');
        expect(view).toContain('<span class="excluded-total">1 excluded finding</span>');
        expect(view).toContain('Suppressed evaluations</dt><dd>3</dd>');
      }
    }
  });

  test('includes evidence paths in coverage when they differ from the name', () => {
    const html = renderHtml(buildAssessment({
      ...reportInput,
      files: [
        { name: 'edge-5', path: 'edge-5', state: 'scanned', results: [] },
        { name: 'edge-6', path: 'devices/edge-6', state: 'scanned', results: [] },
      ],
    }));
    expect(html).toContain('<td><strong>edge-5</strong></td>');
    expect(html).toContain('<td><strong>edge-6</strong><span class="meta">devices/edge-6</span></td>');
  });

  test('emits no individual details or detail script for executive reports', () => {
    const projected = buildAssessment({ ...reportInput, audience: 'executive' });
    const internal = buildAssessment(reportInput);
    const html = renderHtml({ ...projected, devices: internal.devices, findings: internal.findings });
    expect(html).toContain('2 devices need priority review');
    expect(html).toContain('Priority actions');
    expect(html).toContain('Verify the IP source routing default');
    expect(html).toContain("script-src 'none'");
    for (const value of ['<script>', 'id="findings"', 'id="device-', 'data-filter-action', 'edge-1', 'Partial result',
      privateRule, 'onerror', 'internal-rule-hash']) {
      expect(html).not.toContain(value);
    }
  });

  test('anonymised reports keep usable aliased detail', () => {
    const html = renderHtml(buildAssessment({ ...reportInput, audience: 'anonymised' }));
    expect(html).toContain('id="findings"');
    // Aliases follow a per-report salt, so any device with findings may be the linked one.
    expect(html).toMatch(/href="#device-\d+">D\d+<\/a>/);
    expect(html).toContain('>R1</a>');
    for (const value of [privateRule, 'edge-1', 'edge-platform', 'internal-capture-stamp', 'internal-rule-hash', 'onerror']) {
      expect(html).not.toContain(value);
    }
  });

  test('empty file-based scans explain the lack of evidence', () => {
    const html = renderHtml(buildAssessment({ ...reportInput, files: [], inventory: false }));
    expect(html).toContain('No evidence to assess');
    expect(html).toContain('Files included');
    expect(html).toContain('No individual findings were recorded.');
    expect(html).not.toContain('<script>');
  });

  test('distinguishes oversized and statement-free files in coverage and print', () => {
    const html = renderHtml(buildAssessment({
      ...reportInput,
      inventory: false,
      maxAgeHours: undefined,
      files: [
        { name: 'large.cfg', state: 'tooLarge', results: [] },
        { name: 'empty.cfg', state: 'noStatements', results: [] },
        { name: 'comments.cfg', state: 'noStatements', results: [] },
      ],
    }));
    const coverage = html.match(/<section id="coverage"[\s\S]*?<\/section>/)?.[0];
    const printed = html.match(/<article id="print-overview"[\s\S]*?<\/article>/)?.[0];
    expect(coverage).toContain('<td>Over size limit');
    expect(coverage).toContain('<td>No statements');
    expect(coverage).toContain('1 file over size limit · 2 files without statements');
    expect(printed).toContain('1 file over size limit · 2 files without statements');
  });

  test('shows selected rule category scope on screen and in print', () => {
    for (const audience of ['internal', 'anonymised', 'executive'] as const) {
      const html = renderHtml(buildAssessment({ ...reportInput, categoryFiltered: true, audience }));
      const scope = 'Findings limited to the selected rule category.';
      expect(html.split('<article id="print-overview"')[0]).toContain(scope);
      expect(html.split('<article id="print-overview"')[1]).toContain(scope);
    }
  });
});
