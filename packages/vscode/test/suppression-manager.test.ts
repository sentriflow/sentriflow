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
  SuppressionFileError,
} from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { readFileSync } from 'fs';
import {
  SuppressionFileStore,
  entryDisplayPath,
} from '../src/services/suppressionStore';
import type { SuppressionFs } from '../src/services/suppressionStore';
import {
  lineSuppressionEntry,
  fileSuppressionEntry,
  matchLineEndings,
} from '../src/services/suppressionHelpers';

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
    const out = store.apply([fail('NET-1', 0)], {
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
    const out = store.apply([fail('NET-1', 2), fail('NET-2', 3), fail('NET-3', 0)], {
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
    const outside = store.apply([fail('NET-2', 3)], {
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
      store
        .apply(at.map((l) => fail('NET-1', l)), {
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
