// packages/vscode/test/suppression-manager.test.ts
//
// Unit tests for Suppression Manager utility functions.

import { describe, expect, test } from 'bun:test';
import { join as pathJoin } from 'path';
import {
  relativeToSuppressionFile,
  sameSuppressionEntry,
  isoDate,
} from '../src/services/suppressionHelpers';
import {
  loadSuppressionFile,
  formatSuppressionFile,
  getVendor,
  scan,
  SuppressionFileError,
} from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { readFileSync } from 'fs';
import {
  SuppressionFileStore,
  entryDisplayPath,
} from '../src/services/suppressionStore';
import type { SuppressionFs } from '../src/services/suppressionStore';
import {
  ALL_RULES,
  coveredByWrites,
  lineSuppressionEntry,
  fileSuppressionEntry,
  matchLineEndings,
  planPathSuppressions,
  rulesWithFindings,
  suppressPathsMessage,
  suppressionFileValue,
  suppressionLabel,
  suppressionPattern,
  withoutSuppressedFindings,
  isInsideFolder,
  owningWorkspaceFolder,
  pathCaseIgnored,
} from '../src/services/suppressionHelpers';
import { posix, win32 } from 'path';
import { matchSuppressionGlob } from '@sentriflow/core';

// =============================================================================
// Shared suppression file helpers
// =============================================================================

describe('relativeToSuppressionFile', () => {
  const file = pathJoin('/', 'repo', '.sentriflow-suppressions.json');
  test('returns a posix repo-relative path', () => {
    expect(relativeToSuppressionFile(file, pathJoin('/', 'repo', 'configs', 'r1.cfg'))).toBe(
      'configs/r1.cfg'
    );
  });
  test('returns undefined outside the directory', () => {
    expect(relativeToSuppressionFile(file, pathJoin('/', 'elsewhere', 'r1.cfg'))).toBeUndefined();
  });
});

describe('sameSuppressionEntry', () => {
  test('compares rule (case-insensitive), file and match/line', () => {
    const a = { ruleId: 'net-1', file: 'r1.cfg', match: 'x', reason: 'a' };
    expect(sameSuppressionEntry(a, { ruleId: 'NET-1', file: 'r1.cfg', match: 'x', reason: 'b' })).toBe(true);
    expect(sameSuppressionEntry(a, { ruleId: 'NET-1', file: 'r1.cfg', match: 'y', reason: 'a' })).toBe(false);
    expect(
      sameSuppressionEntry(
        { ruleId: 'NET-1', file: 'r1.cfg', line: 1, reason: 'a' },
        { ruleId: 'NET-1', file: 'r1.cfg', line: 2, reason: 'a' }
      )
    ).toBe(false);
  });
});

describe('isoDate', () => {
  test('formats as YYYY-MM-DD', () => {
    expect(isoDate(new Date(Date.UTC(2026, 11, 1, 23)))).toBe('2026-12-01');
  });
});

describe('lineSuppressionEntry / fileSuppressionEntry', () => {
  const now = new Date(Date.UTC(2026, 11, 1));
  test('line entry records the line and its trimmed text, reason and date', () => {
    expect(lineSuppressionEntry('NET-1', 'r1.cfg', 4, '  enable password x  ', ' lab ', now)).toEqual({
      ruleId: 'NET-1',
      file: 'r1.cfg',
      line: 5,
      match: 'enable password x',
      reason: 'lab',
      created: '2026-12-01',
    });
  });
  test('blank line falls back to the 1-based line number', () => {
    expect(lineSuppressionEntry('NET-1', 'r1.cfg', 4, '   ', 'x', now).line).toBe(5);
  });
  test('file entry has no line or match', () => {
    expect(fileSuppressionEntry('NET-1', 'r1.cfg', 'x', now)).toEqual({
      ruleId: 'NET-1',
      file: 'r1.cfg',
      reason: 'x',
      created: '2026-12-01',
    });
  });
});

describe('matchLineEndings', () => {
  test('keeps CRLF files CRLF and LF files LF', () => {
    expect(matchLineEndings('a\nb\n', 'x\r\ny\r\n')).toBe('a\r\nb\r\n');
    expect(matchLineEndings('a\nb\n', 'x\ny\n')).toBe('a\nb\n');
    expect(matchLineEndings('a\nb\n', undefined)).toBe('a\nb\n');
  });
});

// In-memory file system for the store.
function memFs(initial: Record<string, string> = {}): SuppressionFs & { files: Map<string, string> } {
  const files = new Map(Object.entries(initial));
  return {
    files,
    exists: (p) => files.has(p),
    size: (p) => Buffer.byteLength(files.get(p) ?? ''),
    read: (p) => {
      const t = files.get(p);
      if (t === undefined) throw new Error(`ENOENT ${p}`);
      return t;
    },
    write: (p, text) => {
      files.set(p, text);
    },
  };
}

const ROOT = pathJoin('/', 'repo');
const SFILE = pathJoin(ROOT, '.sentriflow-suppressions.json');
const NOW = () => new Date(Date.UTC(2026, 5, 1));

function fail(ruleId: string, line: number): RuleResult {
  return {
    passed: false,
    message: 'x',
    ruleId,
    nodeId: 'n',
    level: 'warning',
    loc: { startLine: line, endLine: line },
  };
}

/**
 * What a scan of `doc` keeps and suppresses, through the call the editor
 * makes: scan() with the store's options as its suppressions, here with one
 * whole-configuration rule that reports `results` (Cisco IOS when no vendor
 * is given).
 */
function applyStore(
  store: SuppressionFileStore,
  results: RuleResult[],
  doc: { text: string; vendor?: VendorSchema; absPath?: string; suppressionFile?: string }
) {
  const reporter: IRule = {
    id: 'TEST-REPORTER',
    scope: 'config',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: () => results,
  };
  const out = scan(doc.text, {
    vendor: doc.vendor ?? getVendor('cisco-ios'),
    rules: { forVendor: () => [reporter] },
    suppressions: store.scanOptions(doc),
  });
  return { kept: out.results, suppressed: out.suppressed };
}

describe('SuppressionFileStore', () => {
  test('locate uses the workspace folder root only (like the CLI from that folder)', () => {
    expect(new SuppressionFileStore(memFs(), NOW).locate(ROOT)).toBe(SFILE);
    const fs = memFs({ [SFILE]: formatSuppressionFile([]) });
    expect(new SuppressionFileStore(fs, NOW).locate(pathJoin(ROOT, 'sub'))).toBe(
      pathJoin(ROOT, 'sub', '.sentriflow-suppressions.json')
    );
  });

  test('add creates the file with a valid, CLI-readable entry and rejects duplicates', () => {
    const fs = memFs();
    const store = new SuppressionFileStore(fs, NOW);
    const entry = lineSuppressionEntry('NET-1', 'configs/r1.cfg', 1, 'enable password x', 'lab');
    expect(store.add(SFILE, entry)).toBe(true);
    expect(store.add(SFILE, { ...entry, reason: 'other reason' })).toBe(false);
    const text = fs.files.get(SFILE) ?? '';
    expect(loadSuppressionFile(text).entries).toEqual([entry]);
  });

  test('writes preserve CRLF line endings of an existing file', () => {
    const fs = memFs({ [SFILE]: formatSuppressionFile([]).replace(/\n/g, '\r\n') });
    const store = new SuppressionFileStore(fs, NOW);
    store.add(SFILE, fileSuppressionEntry('NET-1', 'r1.cfg', 'x'));
    const text = fs.files.get(SFILE) ?? '';
    expect(text.split('\n').slice(0, -1).every((l) => l.endsWith('\r'))).toBe(true);
  });

  test('never overwrites an invalid file; load reports the error and applies nothing', () => {
    const bad = JSON.stringify({ version: 1, suppressions: [{ ruleId: 'NET-1', file: 'r1.cfg' }] });
    const fs = memFs({ [SFILE]: bad });
    const store = new SuppressionFileStore(fs, NOW);
    expect(() => store.add(SFILE, fileSuppressionEntry('NET-2', 'r1.cfg', 'x'))).toThrow(
      SuppressionFileError
    );
    expect(fs.files.get(SFILE)).toBe(bad);
    const state = store.load(SFILE);
    expect(state.error).toContain('reason');
    expect(state.active).toEqual([]);
  });

  test('remove deletes matching entries and leaves the file untouched when none match', () => {
    const a = fileSuppressionEntry('NET-1', 'r1.cfg', 'x');
    const b = fileSuppressionEntry('NET-2', 'r1.cfg', 'x');
    const original = formatSuppressionFile([a, b]);
    const fs = memFs({ [SFILE]: original });
    const store = new SuppressionFileStore(fs, NOW);
    expect(store.remove(SFILE, (e) => e.ruleId === 'NET-9')).toBe(0);
    expect(fs.files.get(SFILE)).toBe(original);
    expect(store.remove(SFILE, (e) => e.ruleId === 'NET-1')).toBe(1);
    expect(store.load(SFILE).all).toEqual([b]);
  });

  test('expired entries are listed but not applied', () => {
    const fs = memFs({
      [SFILE]: formatSuppressionFile([{ ruleId: 'NET-1', file: 'r1.cfg', reason: 'x', expires: '2026-01-01' }]),
    });
    const store = new SuppressionFileStore(fs, NOW);
    expect(store.load(SFILE).all).toHaveLength(1);
    expect(store.load(SFILE).active).toHaveLength(0);
    const out = applyStore(store, [fail('NET-1', 0)], {
      text: 'hostname r1',
      absPath: pathJoin(ROOT, 'r1.cfg'),
      suppressionFile: SFILE,
    });
    expect(out.kept).toHaveLength(1);
  });

  test('apply honours inline directives and file entries like the CLI', () => {
    const text = [
      'hostname r1',
      '! sentriflow-disable-next-line NET-1 -- inline reason',
      'enable password x',
      'snmp-server community public RW',
    ].join('\n');
    const fs = memFs({
      [SFILE]: formatSuppressionFile([
        { ruleId: 'NET-2', file: 'configs/*.cfg', match: 'snmp-server community', reason: 'file reason' },
      ]),
    });
    const store = new SuppressionFileStore(fs, NOW);
    const out = applyStore(store, [fail('NET-1', 2), fail('NET-2', 3), fail('NET-3', 0)], {
      text,
      vendor: getVendor('cisco-ios'),
      absPath: pathJoin(ROOT, 'configs', 'r1.cfg'),
      suppressionFile: SFILE,
    });
    expect(out.kept.map((r) => r.ruleId)).toEqual(['NET-3']);
    expect(out.suppressed.map((s) => [s.result.ruleId, s.suppression.kind, s.suppression.justification])).toEqual([
      ['NET-1', 'inSource', 'inline reason'],
      ['NET-2', 'external', 'file reason'],
    ]);

    // A document outside the suppression file's directory only gets inline suppressions.
    const outside = applyStore(store, [fail('NET-2', 3)], {
      text,
      vendor: getVendor('cisco-ios'),
      absPath: pathJoin('/', 'elsewhere', 'configs', 'r1.cfg'),
      suppressionFile: SFILE,
    });
    expect(outside.kept).toHaveLength(1);
  });

  test('a suppression file over 5 MB is not read (same cap as the CLI)', () => {
    const fs = memFs({ [SFILE]: formatSuppressionFile([]) });
    let read = false;
    const store = new SuppressionFileStore(
      { ...fs, size: () => 5 * 1024 * 1024 + 1, read: (p) => ((read = true), fs.read(p)) },
      NOW
    );
    const state = store.load(SFILE);
    expect(read).toBe(false);
    expect(state.error).toContain('exceeds');
    expect(state.active).toEqual([]);
    expect(() => store.add(SFILE, fileSuppressionEntry('NET-1', 'r1.cfg', 'x'))).toThrow(/exceeds/);
  });

  test('a cached file is re-read after invalidate', () => {
    const fs = memFs({ [SFILE]: formatSuppressionFile([]) });
    const store = new SuppressionFileStore(fs, NOW);
    expect(store.load(SFILE).all).toHaveLength(0);
    fs.files.set(SFILE, formatSuppressionFile([fileSuppressionEntry('NET-1', 'r1.cfg', 'x')]));
    expect(store.load(SFILE).all).toHaveLength(0);
    store.invalidate();
    expect(store.load(SFILE).all).toHaveLength(1);
  });
});

describe('suppress this occurrence on duplicate lines (review)', () => {
  test('only the chosen occurrence is suppressed, also after lines shift', () => {
    const lines = ['line vty 0 4', ' transport input telnet', 'line vty 5 15', ' transport input telnet'];
    const fs = memFs();
    const store = new SuppressionFileStore(fs, NOW);
    store.add(SFILE, lineSuppressionEntry('NET-1', 'r1.cfg', 3, lines[3] ?? '', 'one vty only'));
    const apply = (text: string[], at: number[]) =>
      applyStore(store, at.map((l) => fail('NET-1', l)), {
          text: text.join('\n'),
          absPath: pathJoin(ROOT, 'r1.cfg'),
          suppressionFile: SFILE,
        })
        .suppressed.map((s) => s.result.loc?.startLine);
    expect(apply(lines, [1, 3])).toEqual([3]);
    expect(apply(['!', ...lines], [2, 4])).toEqual([4]);
  });

  test('two occurrences on different lines are different entries', () => {
    const a = lineSuppressionEntry('NET-1', 'r1.cfg', 1, ' transport input telnet', 'x');
    const b = lineSuppressionEntry('NET-1', 'r1.cfg', 3, ' transport input telnet', 'x');
    expect(sameSuppressionEntry(a, b)).toBe(false);
    expect(sameSuppressionEntry(a, { ...a, reason: 'other' })).toBe(true);
  });
});

describe('entryDisplayPath', () => {
  test('shows entries relative to the workspace folder', () => {
    const nested = pathJoin(ROOT, 'site', '.sentriflow-suppressions.json');
    expect(entryDisplayPath(ROOT, nested, { ruleId: 'X', file: 'r1.cfg', reason: 'x' })).toBe('site/r1.cfg');
    expect(entryDisplayPath(pathJoin(ROOT, 'site', 'sub'), nested, { ruleId: 'X', file: 'r1.cfg', reason: 'x' })).toBe(
      'r1.cfg'
    );
  });
});

describe('bundled JSON schema', () => {
  test('is identical to the core schema (editor validation matches the CLI)', () => {
    const bundled = readFileSync(pathJoin(import.meta.dir, '..', 'schemas', 'sentriflow-suppressions.schema.json'), 'utf-8');
    const core = readFileSync(
      pathJoin(import.meta.dir, '..', '..', 'core', 'src', 'suppressions', 'schema.json'),
      'utf-8'
    );
    expect(JSON.parse(bundled)).toEqual(JSON.parse(core));
  });
});

// =============================================================================
// Suppress from the Explorer: files, folders and workspace roots
// =============================================================================

describe('suppressionPattern', () => {
  const w = pathJoin('/', 'w');
  test('a file is its relative path, a folder <rel>/**, the root itself **', () => {
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'configs', 'a.cfg'), isDirectory: false })).toBe('configs/a.cfg');
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'configs'), isDirectory: true })).toBe('configs/**');
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'configs', 'site'), isDirectory: true })).toBe('configs/site/**');
    expect(suppressionPattern(w, { absPath: w, isDirectory: true })).toBe('**');
  });
  test('paths outside the root are refused; a name that starts like the root is not inside it', () => {
    expect(suppressionPattern(w, { absPath: pathJoin('/', 'elsewhere', 'a.cfg'), isDirectory: false })).toBeUndefined();
    expect(suppressionPattern(w, { absPath: pathJoin('/', 'w2', 'a.cfg'), isDirectory: false })).toBeUndefined();
    expect(suppressionPattern(w, { absPath: pathJoin('/', 'w2'), isDirectory: true })).toBeUndefined();
    expect(suppressionPattern(w, { absPath: pathJoin('/'), isDirectory: true })).toBeUndefined();
  });
  test('a file or folder whose name starts with two dots is inside', () => {
    expect(suppressionPattern(w, { absPath: pathJoin(w, '..lab'), isDirectory: true })).toBe('..lab/**');
  });
});

describe('planPathSuppressions', () => {
  const w1 = pathJoin('/', 'w1');
  const w2 = pathJoin('/', 'w2');
  const locate = (root: string): string => pathJoin(root, '.sentriflow-suppressions.json');

  test('each path goes to the file of the folder that owns it; outside paths are refused', () => {
    const plan = planPathSuppressions(
      [
        { absPath: pathJoin(w1, 'a.cfg'), isDirectory: false },
        { absPath: pathJoin(w2, 'site'), isDirectory: true },
        { absPath: w2, isDirectory: true },
        { absPath: pathJoin('/', 'tmp', 'x.cfg'), isDirectory: false },
      ],
      [w1, w2],
      locate
    );
    expect(plan.writes).toEqual([
      { suppressionFile: locate(w1), root: w1, file: 'a.cfg' },
      { suppressionFile: locate(w2), root: w2, file: 'site/**' },
      { suppressionFile: locate(w2), root: w2, file: '**' },
    ]);
    expect(plan.refused).toEqual([pathJoin('/', 'tmp', 'x.cfg')]);
  });

  test('nested workspace folders: the innermost owns the path, whatever the order', () => {
    const w = pathJoin('/', 'w');
    const inner = pathJoin(w, 'inner');
    for (const roots of [[w, inner], [inner, w]]) {
      const plan = planPathSuppressions([{ absPath: pathJoin(inner, 'a.cfg'), isDirectory: false }], roots, locate);
      expect(plan.writes).toEqual([{ suppressionFile: locate(inner), root: inner, file: 'a.cfg' }]);
      const root = planPathSuppressions([{ absPath: inner, isDirectory: true }], roots, locate);
      expect(root.writes).toEqual([{ suppressionFile: locate(inner), root: inner, file: '**' }]);
    }
  });

  test('the same target twice is one write; no roots refuses everything', () => {
    const t = { absPath: pathJoin(w1, 'a.cfg'), isDirectory: false };
    expect(planPathSuppressions([t, t], [w1], locate).writes).toHaveLength(1);
    expect(planPathSuppressions([t, t], [], locate)).toEqual({ writes: [], refused: [t.absPath] });
  });
});

describe('rulesWithFindings', () => {
  const w = pathJoin('/', 'w');
  const diagnostics = [
    { absPath: pathJoin(w, 'configs', 'a.cfg'), ruleIds: ['R1', 'R1', 'R2'] },
    { absPath: pathJoin(w, 'other', 'b.cfg'), ruleIds: ['R3'] },
    { absPath: pathJoin(w, 'configsx', 'c.cfg'), ruleIds: ['R4'] },
  ];
  test('counts the findings under a folder, most first, then by id', () => {
    expect(rulesWithFindings(diagnostics, [{ absPath: pathJoin(w, 'configs'), isDirectory: true }])).toEqual([
      { ruleId: 'R1', findings: 2 },
      { ruleId: 'R2', findings: 1 },
    ]);
  });
  test('a file target counts that file only; several targets add up; ties sort by id', () => {
    expect(
      rulesWithFindings(diagnostics, [
        { absPath: pathJoin(w, 'other', 'b.cfg'), isDirectory: false },
        { absPath: pathJoin(w, 'configsx', 'c.cfg'), isDirectory: false },
      ])
    ).toEqual([
      { ruleId: 'R3', findings: 1 },
      { ruleId: 'R4', findings: 1 },
    ]);
    expect(rulesWithFindings(diagnostics, [{ absPath: w, isDirectory: true }]).map((r) => r.ruleId)).toEqual([
      'R1',
      'R2',
      'R3',
      'R4',
    ]);
    expect(rulesWithFindings(diagnostics, [{ absPath: pathJoin(w, 'configs'), isDirectory: false }])).toEqual([]);
  });
});

describe('suppressionLabel', () => {
  test('* reads All rules with its path; any other id is itself', () => {
    expect(ALL_RULES).toBe('*');
    expect(suppressionLabel('*', 'configs/**')).toBe('All rules \u2014 configs/**');
    expect(suppressionLabel('NET-001', 'a.cfg')).toBe('NET-001');
  });
});

describe('suppressPathsMessage', () => {
  test('says how many rules for which paths, or that they were there already', () => {
    expect(suppressPathsMessage(['NET-1'], ['a.cfg'], { added: 1, existing: 0 })).toBe(
      'SentriFlow: Suppressed 1 rule for a.cfg'
    );
    expect(suppressPathsMessage(['NET-1', 'NET-2'], ['a.cfg', 'lab/**'], { added: 3, existing: 1 })).toBe(
      'SentriFlow: Suppressed 2 rules for a.cfg, lab/** (1 entry was already there)'
    );
    expect(suppressPathsMessage(['*'], ['**'], { added: 1, existing: 0 })).toBe('SentriFlow: Suppressed all rules for **');
    expect(suppressPathsMessage(['NET-1'], ['a.cfg'], { added: 0, existing: 1 })).toBe(
      'SentriFlow: Already suppressed: 1 rule for a.cfg'
    );
  });
});

describe('the findings a new suppression hides at once', () => {
  const w = pathJoin('/', 'w');
  const inner = pathJoin(w, 'inner');
  const locate = (root: string): string => pathJoin(root, '.sentriflow-suppressions.json');

  test('coveredByWrites matches files the way a scan applies the entries', () => {
    const { writes } = planPathSuppressions(
      [
        { absPath: pathJoin(w, 'lab'), isDirectory: true },
        { absPath: pathJoin(w, 'r1.cfg'), isDirectory: false },
      ],
      [w, inner],
      locate
    );
    expect(coveredByWrites(pathJoin(w, 'lab', 'x', 'a.cfg'), writes, [w, inner])).toBe(true);
    expect(coveredByWrites(pathJoin(w, 'r1.cfg'), writes, [w, inner])).toBe(true);
    expect(coveredByWrites(pathJoin(w, 'r2.cfg'), writes, [w, inner])).toBe(false);
    expect(coveredByWrites(pathJoin(w, 'labx', 'a.cfg'), writes, [w, inner])).toBe(false);
    const root = planPathSuppressions([{ absPath: w, isDirectory: true }], [w, inner], locate).writes;
    expect(coveredByWrites(pathJoin(w, 'any', 'b.cfg'), root, [w, inner])).toBe(true);
    // inner has a suppression file of its own, which a scan of its files uses
    expect(coveredByWrites(pathJoin(inner, 'b.cfg'), root, [w, inner])).toBe(false);
    expect(coveredByWrites(pathJoin('/', 'elsewhere', 'b.cfg'), root, [w, inner])).toBe(false);
  });

  test('withoutSuppressedFindings drops only SentriFlow findings of the rules, all of them for *', () => {
    const diags = [
      { source: 'SentriFlow', code: 'R1' },
      { source: 'SentriFlow', code: { value: 'r2', target: 'https://example.invalid' } },
      { source: 'SentriFlow', code: 'R3' },
      { source: 'sentriflow-vendor', code: 'vendor-undetected' },
      { source: 'other', code: 'R1' },
    ];
    expect(withoutSuppressedFindings(diags, ['R1', 'R2'])).toEqual(diags.slice(2));
    expect(withoutSuppressedFindings(diags, ['*'])).toEqual(diags.slice(3));
    // a SentriFlow diagnostic without a rule id is not a rule finding
    const noRule = [{ source: 'SentriFlow' }, { source: 'SentriFlow', code: 'R1' }];
    expect(withoutSuppressedFindings(noRule, ['*'])).toEqual(noRule.slice(0, 1));
    expect(withoutSuppressedFindings(diags, [])).toEqual(diags);
  });
});

describe('SuppressionFileStore with * entries', () => {
  test('add, duplicate, remove and a file the CLI accepts', () => {
    const fs = memFs();
    const store = new SuppressionFileStore(fs, NOW);
    const entry = { ruleId: '*', file: 'configs/**', reason: 'r' };
    expect(store.add(SFILE, entry)).toBe(true);
    expect(store.add(SFILE, { ...entry, reason: 'another' })).toBe(false);
    expect(store.add(SFILE, { ...entry, file: '**' })).toBe(true);
    const text = fs.files.get(SFILE) ?? '';
    expect(loadSuppressionFile(text).entries).toEqual([entry, { ...entry, file: '**' }]);
    const out = applyStore(store, [fail('NET-1', 0), fail('NET-2', 0)], {
      text: 'hostname r1',
      absPath: pathJoin(ROOT, 'configs', 'r1.cfg'),
      suppressionFile: SFILE,
    });
    expect(out.kept).toEqual([]);
    expect(store.remove(SFILE, (e) => sameSuppressionEntry(e, entry))).toBe(1);
    expect(store.load(SFILE).all).toEqual([{ ...entry, file: '**' }]);
  });
});

describe('names with glob characters are written escaped', () => {
  const w = pathJoin('/', 'w');
  const sf = pathJoin(w, '.sentriflow-suppressions.json');
  const locate = (root: string): string => pathJoin(root, '.sentriflow-suppressions.json');

  test('suppressionPattern escapes *, ?, [, ], {, } and \\ in names; the /** suffix stays a glob', () => {
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'a?'), isDirectory: true })).toBe('a\\?/**');
    expect(suppressionPattern(w, { absPath: pathJoin(w, '*'), isDirectory: true })).toBe('\\*/**');
    expect(suppressionPattern(w, { absPath: pathJoin(w, '[x]'), isDirectory: true })).toBe('\\[x\\]/**');
    expect(suppressionPattern(w, { absPath: pathJoin(w, '{a,b}'), isDirectory: true })).toBe('\\{a,b\\}/**');
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'r*.cfg'), isDirectory: false })).toBe('r\\*.cfg');
    // on POSIX a backslash is part of the name
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'a\\b.cfg'), isDirectory: false })).toBe('a\\\\b.cfg');
    expect(suppressionPattern(w, { absPath: pathJoin(w, 'lab', 'r1.cfg'), isDirectory: false })).toBe('lab/r1.cfg');
  });

  test('each written pattern matches its own path and not its siblings', () => {
    const cases: [string, boolean, string, string][] = [
      // [name, isDirectory, a path under it, a sibling]
      ['a?', true, 'a?/x.cfg', 'ab/x.cfg'],
      ['*', true, '*/x.cfg', 'prod/x.cfg'],
      ['[x]', true, '[x]/y.cfg', 'x/y.cfg'],
      ['r*.cfg', false, 'r*.cfg', 'r1.cfg'],
      ['a\\b.cfg', false, 'a\\b.cfg', 'a/b.cfg'],
    ];
    for (const [name, isDirectory, inside, sibling] of cases) {
      const pattern = suppressionPattern(w, { absPath: pathJoin(w, name), isDirectory }) ?? '';
      expect({ name, inside: matchSuppressionGlob(pattern, inside) }).toEqual({ name, inside: true });
      expect({ name, sibling: matchSuppressionGlob(pattern, sibling) }).toEqual({ name, sibling: false });
      const { writes } = planPathSuppressions([{ absPath: pathJoin(w, name), isDirectory }], [w], locate);
      expect(coveredByWrites(pathJoin(w, ...inside.split('/')), writes, [w])).toBe(true);
      expect(coveredByWrites(pathJoin(w, ...sibling.split('/')), writes, [w])).toBe(false);
    }
  });

  test('the editor actions write the file escaped; a scan matches it against the raw path', () => {
    const file = pathJoin(w, 'lab', 'r*.cfg');
    expect(suppressionFileValue(sf, file)).toBe('lab/r\\*.cfg');
    expect(relativeToSuppressionFile(sf, file)).toBe('lab/r*.cfg');
    expect(matchSuppressionGlob(suppressionFileValue(sf, file) ?? '', relativeToSuppressionFile(sf, file) ?? '')).toBe(true);
    expect(matchSuppressionGlob(suppressionFileValue(sf, file) ?? '', 'lab/r1.cfg')).toBe(false);
  });

  test('a name that starts with two dots is inside, for writing and for scanning', () => {
    expect(relativeToSuppressionFile(sf, pathJoin(w, '..lab', 'x.cfg'))).toBe('..lab/x.cfg');
    expect(relativeToSuppressionFile(sf, pathJoin(w, '..', 'x.cfg'))).toBeUndefined();
    const { writes } = planPathSuppressions([{ absPath: pathJoin(w, '..lab'), isDirectory: true }], [w], locate);
    expect(writes.map((x) => x.file)).toEqual(['..lab/**']);
    expect(matchSuppressionGlob('..lab/**', relativeToSuppressionFile(sf, pathJoin(w, '..lab', 'x.cfg')) ?? '')).toBe(true);
  });

  test('Windows: backslash separators become / before escaping, never escapes', () => {
    const root = 'C:\\w';
    expect(suppressionPattern(root, { absPath: 'C:\\w\\lab\\r1.cfg', isDirectory: false }, win32)).toBe('lab/r1.cfg');
    expect(suppressionPattern(root, { absPath: 'C:\\w\\site\\[x]', isDirectory: true }, win32)).toBe('site/\\[x\\]/**');
    expect(suppressionPattern(root, { absPath: 'C:\\w', isDirectory: true }, win32)).toBe('**');
    expect(suppressionPattern(root, { absPath: 'D:\\w\\a.cfg', isDirectory: false }, win32)).toBeUndefined();
    expect(suppressionPattern(root, { absPath: 'C:\\w2\\a.cfg', isDirectory: false }, win32)).toBeUndefined();
    expect(suppressionPattern(root, { absPath: 'C:\\w\\..lab', isDirectory: true }, win32)).toBe('..lab/**');
    const wsf = 'C:\\w\\.sentriflow-suppressions.json';
    expect(relativeToSuppressionFile(wsf, 'C:\\w\\lab\\[1].cfg', win32)).toBe('lab/[1].cfg');
    expect(suppressionFileValue(wsf, 'C:\\w\\lab\\[1].cfg', win32)).toBe('lab/\\[1\\].cfg');
    expect(matchSuppressionGlob('lab/\\[1\\].cfg', 'lab/[1].cfg')).toBe(true);
    expect(relativeToSuppressionFile(wsf, 'C:\\other\\x.cfg', win32)).toBeUndefined();
  });
});

describe('the store with message, expiry and escapes', () => {
  test('entries that differ only in message are different: add writes both, remove takes one', () => {
    const fs = memFs();
    const store = new SuppressionFileStore(fs, NOW);
    const snmp = { ruleId: '*', file: 'lab/**', message: 'SNMP', reason: 'r' };
    const telnet = { ...snmp, message: 'Telnet' };
    expect(store.add(SFILE, snmp)).toBe(true);
    expect(store.add(SFILE, telnet)).toBe(true);
    // a narrower entry does not make the whole-file entry "already there"
    expect(store.add(SFILE, { ruleId: '*', file: 'lab/**', reason: 'r' })).toBe(true);
    expect(store.remove(SFILE, (e) => sameSuppressionEntry(e, snmp))).toBe(1);
    expect(store.load(SFILE).all.map((e) => e.message)).toEqual(['Telnet', undefined]);
  });

  test('an expired * entry is listed but not applied, and adding it again replaces it', () => {
    const expired = { ruleId: '*', file: '**', reason: 'old', expires: '2026-01-01' };
    const fs = memFs({ [SFILE]: formatSuppressionFile([expired]) });
    const store = new SuppressionFileStore(fs, NOW);
    expect(store.load(SFILE).all).toHaveLength(1);
    expect(store.load(SFILE).active).toHaveLength(0);
    const out = applyStore(store, [fail('NET-1', 0), fail('NET-2', 0)], {
      text: 'hostname r1',
      absPath: pathJoin(ROOT, 'r1.cfg'),
      suppressionFile: SFILE,
    });
    expect(out.kept).toHaveLength(2);
    expect(store.add(SFILE, { ruleId: '*', file: '**', reason: 'new' })).toBe(true);
    expect(store.load(SFILE).all).toEqual([{ ruleId: '*', file: '**', reason: 'new' }]);
    // an active one stays "already there"
    expect(store.add(SFILE, { ruleId: '*', file: '**', reason: 'again' })).toBe(false);
  });

  test('display paths keep escapes; a nested suppression file prefixes its folder', () => {
    expect(entryDisplayPath(ROOT, SFILE, { ruleId: '*', file: 'a\\?/**', reason: 'x' })).toBe('a\\?/**');
    const nested = pathJoin(ROOT, 'si?e', '.sentriflow-suppressions.json');
    expect(entryDisplayPath(ROOT, nested, { ruleId: '*', file: '**', reason: 'x' })).toBe('si\\?e/**');
  });

  test('a symbolic link in place of the suppression file is not written through', async () => {
    const { mkdtempSync, symlinkSync, existsSync: exists, rmSync } = await import('fs');
    const { tmpdir } = await import('os');
    const dir = mkdtempSync(pathJoin(tmpdir(), 'sf-link-'));
    try {
      const target = pathJoin(dir, 'outside-target.json');
      const file = pathJoin(dir, '.sentriflow-suppressions.json');
      symlinkSync(target, file);
      const store = new SuppressionFileStore(undefined, NOW);
      expect(() => store.add(file, { ruleId: '*', file: '**', reason: 'r' })).toThrow(/symbolic link/);
      expect(exists(target)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// The owning folder is found as VS Code finds it: on macOS and Windows a path
// written in another case still lies in the folder. The flag is passed in, so
// both behaviours are tested on every platform.
describe('the owning workspace folder ignores case where the file system does', () => {
  test('pathCaseIgnored: macOS and Windows ignore case, Linux does not', () => {
    expect(pathCaseIgnored('darwin')).toBe(true);
    expect(pathCaseIgnored('win32')).toBe(true);
    expect(pathCaseIgnored('linux')).toBe(false);
  });

  test('isInsideFolder folds case only when told to', () => {
    expect(isInsideFolder('/Users/me/WS', '/users/me/ws/r1.cfg', true, posix)).toBe(true);
    expect(isInsideFolder('/Users/me/WS', '/users/me/ws/r1.cfg', false, posix)).toBe(false);
    expect(isInsideFolder('/Users/me/WS', '/Users/me/WS/r1.cfg', false, posix)).toBe(true);
    expect(isInsideFolder('/Users/me/WS', '/users/me/ws2/r1.cfg', true, posix)).toBe(false);
    expect(isInsideFolder('C:\\Work\\WS', 'c:\\work\\ws\\r1.cfg', true, win32)).toBe(true);
  });

  test('a path written in another case finds its innermost folder only where case is ignored', () => {
    const roots = ['/Users/me/WS', '/Users/me/WS/Lab'];
    expect(owningWorkspaceFolder('/users/me/ws/lab/r1.cfg', roots, true, posix)).toBe('/Users/me/WS/Lab');
    expect(owningWorkspaceFolder('/USERS/ME/WS/core/r1.cfg', roots, true, posix)).toBe('/Users/me/WS');
    expect(owningWorkspaceFolder('/users/me/ws/lab/r1.cfg', roots, false, posix)).toBeUndefined();
    expect(owningWorkspaceFolder('/Users/me/WS/Lab/r1.cfg', roots, false, posix)).toBe('/Users/me/WS/Lab');
    const winRoots = ['C:\\Users\\me\\WS', 'C:\\Users\\me\\WS\\Lab'];
    expect(owningWorkspaceFolder('c:\\users\\me\\ws\\lab\\r1.cfg', winRoots, pathCaseIgnored('win32'), win32)).toBe(
      'C:\\Users\\me\\WS\\Lab'
    );
  });

  test('without a flag, this platform decides', () => {
    const roots = ['/Users/me/WS'];
    expect(owningWorkspaceFolder('/users/me/ws/r1.cfg', roots) !== undefined).toBe(pathCaseIgnored());
  });
});
