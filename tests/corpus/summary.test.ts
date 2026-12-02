import { describe, expect, test } from 'bun:test';
import { MIN_FILES_FOR_RATE, type CorpusReport, type FileRecord } from '../../scripts/corpus/analyze';
import { buildSummary } from '../../scripts/corpus/summary';

const file = (over: Partial<FileRecord> & { path: string; vendor: string }): FileRecord => ({
  source: 's1',
  set: 'x',
  kind: 'device',
  lines: 10,
  features: { banner: false, oneLineBrace: false, inactive: false },
  detected: over.vendor,
  confidence: 'high',
  detectionCorrect: true,
  parse: { ms: 1, crashed: null, warnings: {}, nodes: 3 },
  rules: { ms: 1, findings: {}, errors: {} },
  ...over,
});

const report: CorpusReport = {
  generatedAt: '2026-12-02T10:11:12.000Z',
  engineCommit: 'abc123def456',
  sources: [
    { id: 's1', repo: 'o/a', commit: 'c', license: 'MIT', status: 'ok', files: 4 },
    { id: 's2', repo: 'o/b', commit: 'c', license: 'MIT', status: 'ok', files: 2 },
    { id: 's3', repo: 'o/c', commit: 'c', license: 'MIT', status: 'failed', error: 'x', files: 0 },
  ],
  rules: [
    { id: 'R-1', vendor: 'cisco-ios', exported: true, level: 'warning' },
    { id: 'R-2', vendor: 'juniper-junos', exported: true, level: 'error' },
  ],
  ruleSets: { 'cisco-ios': ['R-1'], 'juniper-junos': ['R-1', 'R-2'] },
  files: [
    file({ path: 'a1', vendor: 'cisco-ios', rules: { ms: 1, findings: { 'R-1': 2 }, errors: {} } }),
    file({
      path: 'a2',
      vendor: 'cisco-ios',
      source: 's2',
      detectionCorrect: false,
      parse: { ms: 1, crashed: null, warnings: { w: 1 }, nodes: 3 },
      rules: { ms: 1, findings: { 'R-1': 3 }, errors: {} },
    }),
    file({ path: 'a3', vendor: 'cisco-ios' }),
    file({ path: 'j1', vendor: 'juniper-junos', rules: { ms: 1, findings: { 'R-1': 1, 'R-2': 4 }, errors: {} } }),
    file({ path: 'sx', vendor: 'cisco-ios', kind: 'syntax', rules: { ms: 1, findings: { 'R-1': 9 }, errors: {} } }),
    file({ path: 'u1', vendor: 'unsupported', detected: null, confidence: 'none', parse: undefined, rules: undefined }),
  ],
};

describe('buildSummary', () => {
  const summary = buildSummary(report);

  test('run and totals exclude syntax and unsupported files', () => {
    expect(summary.schemaVersion).toBe(1);
    expect(summary.run).toEqual({ date: '2026-12-02', engineCommit: 'abc123def456' });
    expect(summary.minFilesForRate).toBe(MIN_FILES_FOR_RATE);
    expect(summary.totals).toEqual({ deviceFiles: 4, sources: 2 });
  });

  test('vendors carry device-file counts only', () => {
    expect(summary.vendors).toEqual({
      'cisco-ios': { deviceFiles: 3, sources: 2, detectionCorrect: 2, parseClean: 2 },
      'juniper-junos': { deviceFiles: 1, sources: 1, detectionCorrect: 1, parseClean: 1 },
    });
  });

  test('rules are split per vendor over device files', () => {
    expect(summary.rules['R-1']).toEqual({
      'cisco-ios': { applicableFiles: 3, filesFired: 2, findings: 5 },
      'juniper-junos': { applicableFiles: 1, filesFired: 1, findings: 1 },
    });
    expect(summary.rules['R-2']).toEqual({
      'juniper-junos': { applicableFiles: 1, filesFired: 1, findings: 4 },
    });
  });
});
