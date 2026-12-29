import { describe, expect, test } from 'bun:test';
import { strFromU8, unzipSync } from 'fflate/browser';
import { buildFleetReport } from '../src/fleet';
import type { FleetReport } from '../src/fleet';
import { buildAssessment } from '../src/model';
import { renderFleetXlsx, renderXlsx } from '../src/xlsx';

const generatedAt = '2026-12-15T01:00:00.000Z';
const fleetNames = ['Fleet Summary', 'Configuration Variants', 'Device Exceptions', 'Coverage Gaps'];
const setting = { group: 'private-group · cisco-ios', setting: 'NTP servers' };
const evidence = { ...setting, device: 'private-device', file: 'configs/private.cfg', lines: '9' };
const fleet: FleetReport = {
  audience: 'internal', generatedAt, groups: 1, devices: 4, excluded: 1, skipped: 0, discoveryWarnings: 0,
  expectedSettings: 1, policyStatus: 'Mismatch', outlierDevices: 1, mismatchDevices: 2, gapDevices: 1,
  summary: [{
    ...setting, devices: 4, compared: 3, unassessed: 1, status: 'Outliers', majorityCount: 2, outliers: 1,
    majority: 'private-ntp.example', expected: 'No explicit setting', matches: 1, mismatches: 2, gapDevices: 1,
  }],
  variants: [{
    ...setting, variant: 'Variant 1', observed: 'private-ntp.example', count: 2, compared: 3,
    peerStatus: 'Majority', policyStatus: 'Differs from expected', expected: 'No explicit setting',
  }],
  exceptions: [{
    ...evidence, observed: '=HYPERLINK("https://example.test", "<private>&")\u0000_x0041_',
    majority: 'private-ntp.example', expected: 'No explicit setting', peerStatus: 'Outlier', policyStatus: 'Matches expected',
  }],
  gaps: [{ ...evidence, lines: '12, 48', kind: 'Unassessed', reason: 'Unsupported NTP server option.' }],
};

function workbook(bytes: Uint8Array) {
  const files = unzipSync(bytes);
  const xml = (path: string) => strFromU8(files[path]!);
  const names = [...xml('xl/workbook.xml').matchAll(/<sheet name="([^"]+)"/g)].map(([, name]) => name);
  return {
    names,
    sheet: (name: string) => xml(`xl/worksheets/sheet${names.indexOf(name) + 1}.xml`),
    contents: () => Object.values(files).map((file) => strFromU8(file)).join('\n'),
  };
}

describe('fleet Excel workbook', () => {
  test('exports the comparison and evidence in four filterable sheets', () => {
    const result = workbook(renderFleetXlsx(fleet));
    expect(result.names).toEqual(fleetNames);
    const summary = result.sheet('Fleet Summary');
    expect(summary).toContain('Verify observed differences against the intended design');
    expect(summary).toContain(generatedAt);
    expect(summary).toContain('<autoFilter ref="A10:O11"/>');
    expect(summary).toContain('<pane xSplit="2" ySplit="10" topLeftCell="C11"');
    expect(summary).toMatch(/r="C11" s="\d+" t="n"><v>4<\/v>/);
    expect(summary).toMatch(/r="D11" s="\d+" t="n"><v>3<\/v>/);
    expect(summary).toMatch(/r="E11" s="\d+" t="n"><v>1<\/v>/);
    expect(summary).toMatch(/r="H11" s="\d+" t="n"><v>0\.6666666666666666<\/v>/);
    expect(summary).toMatch(/r="L11" s="\d+" t="n"><v>0\.3333333333333333<\/v>/);
    expect(result.contents()).toContain('numFmtId="10"');
    expect(summary).toContain('No explicit setting');
    const variants = result.sheet('Configuration Variants');
    expect(variants).toContain('<autoFilter ref="A5:M6"/>');
    expect(variants).toMatch(/r="D6" s="\d+" t="n"><v>2<\/v>/);
    expect(variants).toMatch(/r="E6" s="\d+" t="n"><v>3<\/v>/);
    expect(variants).toContain('>Differs from expected<');
    expect(variants).toContain("location=\"'Fleet Summary'!A1\"");
    const exceptions = result.sheet('Device Exceptions');
    expect(exceptions).toContain('<autoFilter ref="A5:J6"/>');
    expect(exceptions).toContain('<pane xSplit="3" ySplit="5" topLeftCell="D6"');
    expect(exceptions).toContain('configs/private.cfg');
    expect(exceptions).toMatch(/r="E6" s="\d+" t="n"><v>9<\/v>/);
    const gaps = result.sheet('Coverage Gaps');
    expect(gaps).toContain('<autoFilter ref="A5:G6"/>');
    expect(gaps).toContain('<pane xSplit="3" ySplit="5" topLeftCell="D6"');
    expect(gaps).toContain('>12, 48<');
    expect(gaps).toContain('Unsupported NTP server option.');
  });

  test('places the device, source, line and optional inventory identity in separate cells', () => {
    const source = { device: 'SW-Core', file: 'site/access-004.cfg', lines: '13', inventoryId: 'asset-101' };
    const result = workbook(renderFleetXlsx({
      ...fleet, hasInventory: true,
      gaps: [{ ...fleet.gaps[0]!, ...source }],
      exceptions: [{ ...fleet.exceptions[0]!, ...source }],
      variants: [{ ...fleet.variants[0]!, members: [source] }],
    }));
    for (const name of ['Coverage Gaps', 'Device Exceptions']) {
      const sheet = result.sheet(name);
      expect(sheet).toMatch(/r="C6"[^>]*><is><t[^>]*>SW-Core</);
      expect(sheet).toMatch(/r="D6"[^>]*><is><t[^>]*>site\/access-004.cfg</);
      expect(sheet).toMatch(/r="E6"[^>]*><v>13</);
      expect(sheet).toMatch(/r="F6"[^>]*><is><t[^>]*>asset-101</);
    }
    const variants = result.sheet('Configuration Variants');
    expect(variants).toMatch(/r="K7"[^>]*><is><t[^>]*>SW-Core</);
    expect(variants).toMatch(/r="L7"[^>]*><is><t[^>]*>site\/access-004.cfg</);
    expect(variants).toMatch(/r="M7"[^>]*><v>13</);
    expect(variants).toMatch(/r="N7"[^>]*><is><t[^>]*>asset-101</);
  });

  test('groups device evidence beneath each variant in a tie without repeating the counts', () => {
    const base = { ...setting, count: 1, compared: 2, peerStatus: 'Insufficient evidence', policyStatus: 'No expectation' };
    const result = workbook(renderFleetXlsx({ ...fleet, variants: [
      { ...base, variant: 'Variant 1', observed: '192.0.2.10', members: [{ device: 'Edge A', file: 'edge-a.cfg', lines: '10' }] },
      { ...base, variant: 'Variant 2', observed: '192.0.2.20', members: [{ device: 'Edge B', file: 'edge-b.cfg', lines: '20, 31' }] },
    ] }));
    expect(result.names).toEqual(fleetNames);
    const variants = result.sheet('Configuration Variants');
    expect(variants).toContain('Select + beside a variant');
    expect(variants).toContain('<outlinePr summaryBelow="0" showOutlineSymbols="1"/>');
    expect(variants).toContain('outlineLevelRow="1"');
    expect(variants).toContain('<autoFilter ref="A5:M9"/>');
    expect(variants).toMatch(/<row r="6"[^>]* collapsed="1">/);
    expect(variants).toMatch(/<row r="8"[^>]* collapsed="1">/);
    const first = variants.match(/<row r="7"[^>]* hidden="1" outlineLevel="1">(.*?)<\/row>/)?.[1];
    const second = variants.match(/<row r="9"[^>]* hidden="1" outlineLevel="1">(.*?)<\/row>/)?.[1];
    expect(first).toContain('>Variant 1<');
    expect(first).toContain('>192.0.2.10<');
    expect(first).toContain('>Edge A<');
    expect(first).toContain('>edge-a.cfg<');
    expect(first).toMatch(/r="M7" s="\d+" t="n"><v>10<\/v>/);
    expect(first).not.toMatch(/r="[DEF]7"[^>]*t="n"/);
    expect(second).toContain('>Variant 2<');
    expect(second).toContain('>192.0.2.20<');
    expect(second).toContain('>Edge B<');
    expect(second).toContain('>20, 31<');
  });

  test('includes the fleet sheets alongside a rule assessment and links both overviews', () => {
    const assessment = buildAssessment({ generatedAt, version: '0.4.0', files: [] });
    const result = workbook(renderXlsx(assessment, fleet));
    expect(result.names).toEqual(['Brief', 'Actions', 'Findings', 'Coverage', 'Method', ...fleetNames]);
    expect(result.sheet('Brief')).toContain("location=\"'Fleet Summary'!A1\"");
    expect(result.sheet('Fleet Summary')).toContain("location=\"'Brief'!A1\"");
    expect(result.sheet('Configuration Variants')).toContain('private-ntp.example');
    expect(result.sheet('Device Exceptions')).toContain('configs/private.cfg');
    expect(result.sheet('Coverage Gaps')).toContain('Unsupported NTP server option.');
  });

  test('writes evidence as literal text and refuses to clip an oversized fleet cell', () => {
    const result = workbook(renderFleetXlsx(fleet));
    expect(result.sheet('Device Exceptions')).toContain(
      't="inlineStr"><is><t xml:space="preserve">=HYPERLINK(&quot;https://example.test&quot;, &quot;&lt;private&gt;&amp;&quot;)�_x005F_x0041_',
    );
    const contents = result.contents();
    expect(contents).not.toContain('\u0000');
    expect(contents).not.toMatch(/<f(?:\s|>)/);
    expect(contents).not.toContain('TargetMode="External"');
    expect(() => renderFleetXlsx({ ...fleet, variants: [{ ...fleet.variants[0]!, observed: 'a'.repeat(32_768) }] }))
      .toThrow('Cell I6 in Configuration Variants exceeds the Excel limit of 32,767 characters.');
  });

  test('shows zero totals and explains why empty detail sheets have no rows', () => {
    const result = workbook(renderFleetXlsx({
      audience: 'internal', generatedAt, groups: 0, devices: 0, excluded: 0, skipped: 0, discoveryWarnings: 0,
      expectedSettings: 0, policyStatus: 'No expectations', outlierDevices: 0, mismatchDevices: 0, gapDevices: 0,
      summary: [], variants: [], exceptions: [], gaps: [],
    }));
    expect(result.names).toEqual(fleetNames);
    expect(result.sheet('Fleet Summary')).toContain('<v>0</v>');
    expect(result.sheet('Fleet Summary')).toContain('No eligible peer groups were available for comparison.');
    expect(result.sheet('Fleet Summary')).toMatch(/r="D8"[^>]*t="inlineStr"><is><t xml:space="preserve">—<\/t>/);
    expect(result.sheet('Configuration Variants')).toContain('No comparable observations were available.');
    expect(result.sheet('Device Exceptions')).toContain('No peer outliers or policy mismatches were recorded.');
    expect(result.sheet('Coverage Gaps')).toContain('No device-level coverage gaps were recorded.');
  });

  test('keeps anonymous comparison labels and line references from the shared projection', () => {
    const values = ['private-ntp.example'];
    const outside = ['private-time.example'];
    const majority = [{ deviceId: 'private-1.cfg', lines: [4] }, { deviceId: 'private-2.cfg', lines: [5] }];
    const outlier = { deviceId: 'private-3.cfg', lines: [9] };
    const anonymised = buildFleetReport({
      audience: 'anonymised', generatedAt, expected: { ntp: values }, report: {
        groups: [{
          group: 'private-group', vendor: 'cisco-ios', devices: 4, checks: [{
            dimension: 'ntp', status: 'outliers', compared: 3, unknown: ['private-4.cfg'],
            variants: [{ values, devices: majority }, { values: outside, devices: [outlier] }], frequencies: [],
            unassessed: [{ deviceId: 'private-4.cfg', lines: [11], reason: 'private-reason' }],
            majority: { count: 2, values }, outliers: [{ ...outlier, values: outside }],
          }],
        }],
        excluded: [],
      },
    });
    const result = workbook(renderFleetXlsx(anonymised));
    expect(result.names).toEqual(fleetNames);
    const exceptions = result.sheet('Device Exceptions');
    expect(exceptions).toMatch(/>F\d+</);
    expect(exceptions).toMatch(/r="D6" s="\d+" t="n"><v>9<\/v>/);
    expect(exceptions).toMatch(/>Set \d+</);
    expect(exceptions).not.toContain('Source file');
    const variants = result.sheet('Configuration Variants');
    expect(variants).toMatch(/<row [^>]* hidden="1" outlineLevel="1">.*?>F\d+</);
    expect(variants).not.toContain('Source file');
    expect(result.sheet('Coverage Gaps')).toContain('Could not reliably interpret this setting.');
    expect(result.contents()).not.toMatch(/private-|cisco-ios/);
  });

  test('includes only aggregate fleet results in executive workbooks', () => {
    const assessment = buildAssessment({ audience: 'executive', generatedAt, version: '0.4.0', files: [] });
    const executive: FleetReport = {
      ...fleet, audience: 'executive', summary: fleet.summary.map((item) => ({ ...item, group: 'Peer group 1' })),
    };
    const standalone = workbook(renderFleetXlsx(executive));
    expect(standalone.names).toEqual(['Fleet Summary']);
    const combined = workbook(renderXlsx(assessment, executive));
    expect(combined.names).toEqual(['Brief', 'Actions', 'Coverage', 'Method', 'Fleet Summary']);
    expect(combined.sheet('Fleet Summary')).toContain('>Policy mismatches<');
    for (const privateValue of ['private-group', 'private-device', 'private-ntp.example', 'configs/private.cfg', 'No explicit setting']) {
      expect(standalone.contents()).not.toContain(privateValue);
      expect(combined.contents()).not.toContain(privateValue);
    }
    expect(() => renderXlsx(assessment, fleet)).toThrow('The assessment and fleet workbook audiences must match.');
  });
});
