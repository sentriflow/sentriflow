import { describe, expect, test } from 'bun:test';
import {
  analyzeFile,
  countLines,
  detectFeatures,
  proposeTier,
  renderMarkdown,
  summarizeRules,
  summarizeVendors,
  type CorpusReport,
  type FileRecord,
} from '../../scripts/corpus/analyze';
import { compileJsonRule, type IRule } from '@sentriflow/core';

const ruleNoHostname: IRule = {
  id: 'T-HOST-001',
  selector: 'interface',
  vendor: 'cisco-ios',
  metadata: { level: 'warning', obu: 'x', owner: 'x' },
  check: (node) => ({
    passed: false,
    message: 'demo',
    ruleId: 'T-HOST-001',
    nodeId: node.id,
    level: 'warning',
    loc: node.loc,
  }),
};

const ruleThrows: IRule = {
  id: 'T-CRASH-001',
  selector: 'hostname',
  vendor: 'cisco-ios',
  metadata: { level: 'error', obu: 'x', owner: 'x' },
  check: () => {
    throw new Error('boom');
  },
};

const iosText = [
  'hostname r1',
  'interface GigabitEthernet0/1',
  ' ip address 10.0.0.1 255.255.255.0',
  'interface GigabitEthernet0/2',
  ' shutdown',
  'line vty 0 4',
  '',
].join('\n');

const base = { source: 's', set: 'x', path: 'p', kind: 'device' as const };

describe('countLines', () => {
  test('ignores a trailing newline and handles CRLF', () => {
    expect(countLines('a\nb\n')).toBe(2);
    expect(countLines('a\r\nb')).toBe(2);
    expect(countLines('')).toBe(0);
  });
});

describe('detectFeatures', () => {
  test('flags banners, one-line brace blocks and deactivated configuration', () => {
    expect(detectFeatures('hostname r1\nbanner motd ^C\nhi\n^C\n')).toEqual({
      banner: true,
      oneLineBrace: false,
      inactive: false,
    });
    expect(detectFeatures('system { host-name r1; }\n')).toMatchObject({ oneLineBrace: true });
    expect(detectFeatures('set system host-name r1\ndeactivate system syslog\n')).toMatchObject({ inactive: true });
    expect(detectFeatures('interfaces {\n    inactive: ge-0/0/0 {\n')).toMatchObject({ inactive: true, oneLineBrace: false });
    expect(detectFeatures('# a { b }\n')).toMatchObject({ oneLineBrace: false });
  });

  test('a Junos CLI context line such as {master:0} is not a one-line brace block', () => {
    expect(detectFeatures('set system host-name r1\n\n{master:0}\n')).toMatchObject({ oneLineBrace: false });
    expect(detectFeatures('{primary:node0}\n')).toMatchObject({ oneLineBrace: false });
    expect(detectFeatures('    interface "to-p1" { }\n')).toMatchObject({ oneLineBrace: true });
  });
});

describe('analyzeFile', () => {
  test('records detection, parse and per-rule findings including rule crashes', () => {
    const rec = analyzeFile({ ...base, vendor: 'cisco-ios' }, iosText, [ruleNoHostname, ruleThrows]);
    expect(rec.lines).toBe(6);
    expect(rec.detected).toBe('cisco-ios');
    expect(rec.detectionCorrect).toBe(true);
    expect(rec.parse?.crashed).toBeNull();
    expect(rec.parse?.warnings).toEqual({});
    expect(rec.rules?.findings).toEqual({ 'T-HOST-001': 2 });
    expect(rec.rules?.errors).toEqual({ 'T-CRASH-001': 1 });
    expect(rec.features).toEqual({ banner: false, oneLineBrace: false, inactive: false });
  });

  test('counts an aborted JSON rule evaluation as an error, not a finding', () => {
    const ruleAborts = compileJsonRule({
      id: 'T-ABORT-001',
      selector: 'hostname',
      vendor: 'cisco-ios',
      metadata: { level: 'warning', obu: 'x', owner: 'x' },
      // params[5] is undefined on `hostname r1`: a runtime error, so the result is unknown.
      check: { type: 'expr', expr: 'node.params[5].length > 0' },
    });
    const rec = analyzeFile({ ...base, vendor: 'cisco-ios' }, iosText, [ruleAborts]);
    expect(rec.rules?.findings).toEqual({});
    expect(rec.rules?.errors).toEqual({ 'T-ABORT-001': 1 });
  });

  test('counts parser warnings by code', () => {
    const rec = analyzeFile(
      { ...base, vendor: 'juniper-junos' },
      'system {\n  host-name r1;\n',
      []
    );
    expect(rec.parse?.warnings).toEqual({ UNBALANCED_BRACES: 1 });
  });

  test('unsupported files are only checked for detection', () => {
    const rec = analyzeFile(
      { ...base, vendor: 'unsupported' },
      ': Saved\nASA Version 9.8(2)\nhostname fw\n',
      [ruleNoHostname]
    );
    expect(rec.detected).toBeNull();
    expect(rec.detectionCorrect).toBe(true);
    expect(rec.parse).toBeUndefined();
    expect(rec.rules).toBeUndefined();
  });
});

const rec = (over: Partial<FileRecord>): FileRecord => ({
  ...base,
  vendor: 'cisco-ios',
  lines: 1000,
  detected: 'cisco-ios',
  confidence: 'high',
  detectionCorrect: true,
  parse: { ms: 1, crashed: null, warnings: {}, nodes: 10 },
  rules: { ms: 1, findings: {}, errors: {} },
  features: { banner: false, oneLineBrace: false, inactive: false },
  ...over,
});

describe('summaries', () => {
  const records: FileRecord[] = [
    rec({ rules: { ms: 1, findings: { A: 3, B: 1 }, errors: {} } }),
    rec({ rules: { ms: 1, findings: { A: 1 }, errors: {} }, detectionCorrect: false, detected: null, confidence: 'none' }),
    rec({ parse: { ms: 1, crashed: null, warnings: { UNTERMINATED_BLOCK: 2 }, nodes: 1 } }),
    rec({ kind: 'syntax', lines: 10, features: { banner: true, oneLineBrace: false, inactive: false } }),
    rec({ vendor: 'juniper-junos', detected: 'juniper-junos', features: { banner: false, oneLineBrace: true, inactive: true } }),
  ];
  const ruleSets = { 'cisco-ios': ['A', 'B', 'C'] };
  const ruleInfo = [
    { id: 'A', vendor: 'cisco-ios', exported: true, level: 'warning' },
    { id: 'B', vendor: 'cisco-ios', exported: false, level: 'info' },
    { id: 'C', vendor: 'cisco-ios', exported: false, level: 'error' },
  ];

  test('per-vendor summary separates device and syntax files', () => {
    const summaries = summarizeVendors(records, ruleInfo);
    const device = summaries.find((v) => v.vendor === 'cisco-ios' && v.kind === 'device');
    const syntax = summaries.find((v) => v.vendor === 'cisco-ios' && v.kind === 'syntax');
    expect(device?.kind).toBe('device');
    expect(device?.files).toBe(3);
    expect(device?.detectionCorrect).toBe(2);
    expect(device?.parseClean).toBe(2);
    expect(device?.warningFiles).toEqual({ UNTERMINATED_BLOCK: 1 });
    expect(device?.findings).toBe(5);
    expect(device?.findingsExported).toBe(4);
    expect(syntax?.kind).toBe('syntax');
    expect(syntax?.files).toBe(1);
    expect(syntax?.featureFiles.banner).toBe(1);
  });

  test('per-rule summary uses device files of the vendors the rule runs on', () => {
    const rules = summarizeRules(records, ruleInfo, ruleSets);
    const a = rules.find((r) => r.id === 'A');
    expect(a?.applicableFiles).toBe(3);
    expect(a?.filesFired).toBe(2);
    expect(a?.findings).toBe(4);
    expect(a?.findingsPerKloc).toBeCloseTo(4 / 3);
    expect(rules.find((r) => r.id === 'C')?.filesFired).toBe(0);
  });

  test('tier proposal applies the 0013 bar and a minimum sample', () => {
    const [device] = summarizeVendors(records, ruleInfo);
    expect(proposeTier(device, 1).tier).toBe('Experimental');
    const good = summarizeVendors(
      Array.from({ length: 30 }, (_, i) => rec({ source: i % 2 ? 's1' : 's2' })),
      ruleInfo
    )[0];
    expect(proposeTier(good, 2).tier).toBe('Tier 1');
    expect(proposeTier(good, 1).tier).toBe('Experimental');
    expect(proposeTier(undefined, 0).tier).toBe('No corpus');
  });

  test('markdown report contains the per-vendor and noisy-rule tables', () => {
    const report: CorpusReport = {
      generatedAt: '2026-12-01T00:00:00Z',
      engineCommit: 'abc1234',
      sources: [
        { id: 's', repo: 'https://github.com/x/y', commit: '0123456789abcdef0123456789abcdef01234567', license: 'MIT', status: 'ok', files: 4 },
      ],
      rules: ruleInfo,
      ruleSets,
      files: records,
    };
    const md = renderMarkdown(report);
    expect(md).toContain('| cisco-ios |');
    expect(md).toContain('Noisiest rules');
    expect(md).toContain('0123456');
    expect(md).toMatch(/\| juniper-junos \| 1 \| 0 \| 1 \| 1 \|/);
  });

  test('a source kept in the repository shows its path where a repository and commit would be', () => {
    const report: CorpusReport = {
      generatedAt: '2026-12-01T00:00:00Z',
      engineCommit: 'abc1234',
      sources: [{ id: 'community', path: 'tests/fixtures/community', license: 'CC0-1.0', status: 'ok', files: 1 }],
      rules: ruleInfo,
      ruleSets,
      files: records,
    };
    expect(renderMarkdown(report)).toContain('| community | this repository: `tests/fixtures/community` | - | CC0-1.0 | 1 | ok |');
  });
});
