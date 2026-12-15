import { describe, expect, test } from 'bun:test';
import { strFromU8, unzipSync } from 'fflate/browser';
import { buildAssessment } from '../src/model';
import type { Assessment } from '../src/model';
import { renderXlsx } from '../src/xlsx';

const report: Assessment = {
  title: 'Network assessment',
  audience: 'internal',
  generatedAt: '2026-12-15T01:00:00.000Z',
  version: '0.24.1',
  inventory: true,
  maxAgeHours: 24,
  ruleCount: 40,
  ruleHash: 'internal-fingerprint',
  summary: {
    total: 2, required: 2, requiredIncluded: 1, included: 1, affected: 1, withErrors: 1,
    errors: 1, warnings: 0, info: 0, suppressed: 1, excludedFindings: 1, missing: 0,
    stale: 1, partial: 0, unexpected: 0, failed: 0, unsupported: 0, undetected: 0,
    unknownFreshness: 2, future: 0, discoveryWarnings: 3,
  },
  devices: [
    { id: 'D-001', name: 'private-host', path: 'private/location.cfg', vendor: 'private-platform',
      capturedAt: '2026-12-15T00:59:00.000Z', state: 'scanned', scope: 'required', freshness: 'fresh',
      included: true, errors: 1, warnings: 0, info: 0, suppressed: 1 },
  ],
  actions: [
    { id: 'A-001', ruleId: 'network.rule', title: 'Review the network setting', level: 'error',
      absent: false, included: true, count: 1, affected: 1, recommendation: 'Review the setting.',
      verification: 'Rescan to verify.' },
    { id: 'A-002', ruleId: 'private.custom-rule', title: 'Excluded custom title', level: 'warning',
      absent: true, included: false, count: 1, affected: 1, recommendation: 'Excluded custom change',
      verification: 'Excluded custom verification' },
  ],
  findings: [
    { id: 'F-001', actionId: 'A-001', deviceId: 'D-001', ruleId: 'network.rule', level: 'error', included: true,
      absent: false, line: 9, message: '=HYPERLINK("https://example.test", "<private>&")\u0000_x0041_',
      remediation: '  Keep\r\nspacing 🧭  ' },
    { id: 'F-002', actionId: 'A-002', deviceId: 'D-001', ruleId: 'private.custom-rule', level: 'warning',
      included: false, absent: true, line: 123, message: 'Omitted setting.' },
  ],
};

function workbook(assessment: Assessment) {
  const parts = unzipSync(renderXlsx(assessment));
  const xml = (name: string): string => {
    const part = parts[name];
    if (!part) throw new Error(`Missing workbook part ${name}`);
    return strFromU8(part);
  };
  return {
    files: Object.keys(parts),
    xml,
    sheet: (index: number) => xml(`xl/worksheets/sheet${index}.xml`),
    names: () => Array.from(xml('xl/workbook.xml').matchAll(/<sheet name="([^"]+)"/g), ([, name]) => name),
  };
}

describe('renderXlsx', () => {
  test('includes actionable tracking, filters, frozen headings and internal links', () => {
    const result = workbook(report);
    expect(result.names()).toEqual(['Brief', 'Actions', 'Findings', 'Coverage', 'Method']);
    const actions = result.sheet(2);
    expect(actions).toContain('Ticket or evidence');
    expect(actions).toContain('<autoFilter ref="A5:N7"/>');
    expect(actions).toContain('<pane ySplit="5" topLeftCell="A6"');
    expect(actions).toContain('sqref="H6:H7"><formula1>"Open,In progress,Blocked,Verified"</formula1>');
    expect(actions).toContain('Review excluded evidence');
    expect(actions).toContain('Rescan with complete, current evidence');
    expect(actions).not.toContain('Excluded custom change');
    expect(actions).not.toContain('Excluded custom verification');
    expect(result.sheet(1)).toContain('location="\'Actions\'!A6"');
    expect(result.sheet(3)).toContain('location="\'Actions\'!A7"');
    expect(result.sheet(4)).toContain('private/location.cfg');
    expect(result.sheet(5)).toContain('Discovery warnings');
  });

  test('prioritises a warning affecting more files over a warning with more findings', () => {
    const finding = (ruleId: string) => ({
      ruleId, level: 'warning' as const, passed: false, message: 'Review the setting.',
    });
    const widespread = finding('Widespread warning');
    const repeated = finding('Repeated warning');
    const assessment = buildAssessment({
      generatedAt: report.generatedAt,
      version: report.version,
      files: [
        { name: 'first.cfg', state: 'scanned', results: [repeated, repeated, repeated, widespread] },
        { name: 'second.cfg', state: 'scanned', results: [widespread] },
      ],
    });
    expect(workbook(assessment).sheet(1).match(/>(?:Widespread warning|Repeated warning)</g))
      .toEqual(['>Widespread warning<', '>Repeated warning<']);
  });

  test('writes literal text safely, numbers as numbers, and distinguishes omissions from lines', () => {
    const result = workbook(report);
    const findings = result.sheet(3);
    expect(findings).toMatch(/r="H6" s="\d+" t="n"><v>9<\/v><\/c>/);
    expect(findings).toMatch(/r="H7" s="\d+"\/>/);
    expect(findings).toContain('>Omission<');
    expect(findings).toContain('t="inlineStr"><is><t xml:space="preserve">=HYPERLINK(&quot;https://example.test&quot;, &quot;&lt;private&gt;&amp;&quot;)�_x005F_x0041_');
    expect(findings).toContain('  Keep&#13;\nspacing 🧭  ');
    expect(findings).not.toContain('\u0000');
    expect(result.files.some((file) => /externalLinks|vbaProject/i.test(file))).toBe(false);
    for (const file of result.files) {
      expect(result.xml(file)).not.toMatch(/<f(?:\s|>)/);
      expect(result.xml(file)).not.toContain('TargetMode="External"');
    }
  });

  test('limits executive exports to aggregate sheets and hides internal metadata', () => {
    const result = workbook({
      ...report, audience: 'executive', actions: [{ ...report.actions[0]!, publicRule: true }, report.actions[1]!],
    });
    expect(result.names()).toEqual(['Brief', 'Actions', 'Coverage', 'Method']);
    expect(result.sheet(3)).toContain('Unknown freshness');
    expect(result.sheet(3)).toContain('Discovery warnings');
    expect(result.sheet(1)).toContain('Discovery warnings');
    expect(result.sheet(3)).toContain('Scan failed');
    expect(result.sheet(3)).toContain('Unsupported');
    expect(result.sheet(3)).toContain('Undetected');
    expect(result.sheet(3)).toContain('<v>3</v>');
    const contents = result.files.map((file) => result.xml(file)).join('\n');
    expect(contents).toContain('network.rule');
    for (const privateValue of ['private-host', 'private/location.cfg', 'private-platform', 'private.custom-rule',
      'Excluded custom title', 'F-001', 'D-001', 'HYPERLINK(', 'internal-fingerprint']) {
      expect(contents).not.toContain(privateValue);
    }
  });

  test('keeps anonymised source and action references without raw metadata or messages', () => {
    const result = workbook({
      ...report, audience: 'anonymised',
      devices: report.devices.map((device) => ({ ...device, name: 'Device 001' })),
    });
    const contents = result.files.map((file) => result.xml(file)).join('\n');
    expect(contents).toContain('Device 001');
    expect(contents).toContain('F-001');
    expect(contents).toContain('D-001');
    expect(contents).not.toContain('private/location.cfg');
    expect(contents).not.toContain('private-host');
    expect(contents).not.toContain('private-platform');
    expect(contents).not.toContain('HYPERLINK(');
    expect(contents).not.toContain('internal-fingerprint');
  });

  test('reports separate oversized and statement-free coverage counts and statuses', () => {
    const assessment = buildAssessment({
      generatedAt: report.generatedAt,
      version: report.version,
      files: [
        { name: 'large.cfg', state: 'tooLarge', results: [] },
        { name: 'empty.cfg', state: 'noStatements', results: [] },
        { name: 'comments.cfg', state: 'noStatements', results: [] },
      ],
    });
    const detailed = workbook(assessment);
    expect(detailed.sheet(4)).toContain('>Over size limit<');
    expect(detailed.sheet(4)).toContain('>No statements<');
    const executive = workbook({ ...assessment, audience: 'executive', devices: [] });
    expect(executive.sheet(3)).toMatch(/>Over size limit<\/t><\/is><\/c><c [^>]*t="n"><v>1<\/v>/);
    expect(executive.sheet(3)).toMatch(/>No statements<\/t><\/is><\/c><c [^>]*t="n"><v>2<\/v>/);
  });

  test('shows the rule category notice in the Brief and Method across projected audiences', () => {
    const notice = 'Findings limited to the selected rule category.';
    for (const audience of ['internal', 'executive', 'anonymised'] as const) {
      const input = {
        audience,
        title: 'Private assessment title',
        generatedAt: report.generatedAt,
        version: report.version,
        files: [{
          name: 'private-device.cfg', path: 'private/location.cfg', state: 'scanned' as const,
          results: [
            { passed: false, level: 'error' as const, ruleId: 'private.custom-rule', message: 'Private scan message' },
            { passed: false, level: 'warning' as const, ruleId: 'NET-SVC-002', message: 'Private public-rule evidence' },
          ],
        }],
        trustedRuleIds: new Set(['NET-SVC-002']),
      };
      const result = workbook(buildAssessment({ ...input, categoryFiltered: true }));
      expect(result.sheet(1)).toContain(notice);
      expect(result.sheet(result.names().indexOf('Method') + 1)).toContain(notice);
      expect(result.sheet(2)).toContain('NET-SVC-002');
      const contents = result.files.map((file) => result.xml(file)).join('\n');
      for (const privateValue of ['Private assessment title', 'private-device.cfg', 'private/location.cfg',
        'private.custom-rule', 'Private scan message', 'Private public-rule evidence']) {
        if (audience === 'internal') expect(contents).toContain(privateValue);
        else expect(contents).not.toContain(privateValue);
      }
      expect(result.names().includes('Findings')).toBe(audience !== 'executive');

      const unfiltered = workbook(buildAssessment({ ...input, categoryFiltered: false }));
      expect(unfiltered.sheet(1)).not.toContain(notice);
      expect(unfiltered.sheet(unfiltered.names().indexOf('Method') + 1)).not.toContain(notice);
    }
  });

  test('makes empty sheets navigable and limits Excel text cell length', () => {
    const result = workbook({
      ...report, title: 'a'.repeat(32_766) + '🧭tail', actions: [], findings: [], devices: [],
    });
    expect(result.sheet(1)).toContain('a'.repeat(32_766) + '…');
    expect(result.sheet(1)).not.toContain('🧭');
    expect(result.sheet(2)).toContain('No actions were generated');
    expect(result.sheet(2)).not.toContain('dataValidations');
    expect(result.sheet(3)).toContain('No findings were recorded');
    expect(result.sheet(4)).toContain('No evidence sources were recorded');
  });

  test('splits findings into filterable sheets and adds page navigation', () => {
    const finding = report.findings[0]!;
    const result = workbook({
      ...report, findings: Array.from({ length: 20_001 }, (_, index) => ({
        ...finding, id: `F-${index + 1}`,
      })),
    });
    expect(result.names()).toEqual(['Brief', 'Actions', 'Findings', 'Findings 2', 'Coverage', 'Method']);
    expect(result.sheet(3)).toContain('<autoFilter ref="A5:K20005"/>');
    expect(result.sheet(3)).toContain('location="\'Findings 2\'!A1"');
    expect(result.sheet(4)).toContain('<autoFilter ref="A5:K6"/>');
    expect(result.sheet(4)).toContain('>F-20001<');
    expect(result.sheet(4)).not.toContain('>F-20000<');
    expect(result.sheet(4)).toContain('location="\'Findings\'!A1"');
  });
});
