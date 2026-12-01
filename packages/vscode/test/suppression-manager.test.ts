// packages/vscode/test/suppression-manager.test.ts
//
// Unit tests for Suppression Manager utility functions.

import { describe, expect, test } from 'bun:test';
import { join as pathJoin } from 'path';
import {
  contentHash,
  truncateForPreview,
  MAX_PREVIEW_LENGTH,
  relativeToSuppressionFile,
  sameSuppressionEntry,
  legacyToFileEntry,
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
  planLegacyMigration,
  entryDisplayPath,
} from '../src/services/suppressionStore';
import type { SuppressionFs } from '../src/services/suppressionStore';
import {
  lineSuppressionEntry,
  fileSuppressionEntry,
  matchLineEndings,
} from '../src/services/suppressionHelpers';

// =============================================================================
// contentHash Tests
// =============================================================================

describe('contentHash', () => {
  test('returns consistent hash for same content', () => {
    const hash1 = contentHash('no ip domain-lookup');
    const hash2 = contentHash('no ip domain-lookup');
    expect(hash1).toBe(hash2);
  });

  test('ignores leading whitespace', () => {
    const hash1 = contentHash('  no ip domain-lookup');
    const hash2 = contentHash('no ip domain-lookup');
    expect(hash1).toBe(hash2);
  });

  test('ignores trailing whitespace', () => {
    const hash1 = contentHash('no ip domain-lookup  ');
    const hash2 = contentHash('no ip domain-lookup');
    expect(hash1).toBe(hash2);
  });

  test('ignores mixed leading/trailing whitespace', () => {
    const hash1 = contentHash('  no ip domain-lookup  ');
    const hash2 = contentHash('no ip domain-lookup');
    expect(hash1).toBe(hash2);
  });

  test('ignores tabs in leading/trailing whitespace', () => {
    const hash1 = contentHash('\t\tno ip domain-lookup\t');
    const hash2 = contentHash('no ip domain-lookup');
    expect(hash1).toBe(hash2);
  });

  test('different content produces different hash', () => {
    const hash1 = contentHash('line A');
    const hash2 = contentHash('line B');
    expect(hash1).not.toBe(hash2);
  });

  test('preserves internal whitespace differences', () => {
    const hash1 = contentHash('no  ip domain-lookup'); // two spaces
    const hash2 = contentHash('no ip domain-lookup'); // one space
    expect(hash1).not.toBe(hash2);
  });

  test('returns string in base36 format', () => {
    const hash = contentHash('test line');
    // base36 contains only 0-9 and a-z
    expect(hash).toMatch(/^[0-9a-z]+$/);
  });

  test('handles empty string', () => {
    const hash = contentHash('');
    expect(typeof hash).toBe('string');
    expect(hash.length).toBeGreaterThan(0);
  });

  test('handles whitespace-only string', () => {
    const hash1 = contentHash('   ');
    const hash2 = contentHash('');
    expect(hash1).toBe(hash2); // trimmed to empty
  });

  test('handles unicode characters', () => {
    const hash1 = contentHash('interface 日本語');
    const hash2 = contentHash('interface 日本語');
    expect(hash1).toBe(hash2);
  });

  test('handles long lines', () => {
    const longLine = 'a'.repeat(10000);
    const hash = contentHash(longLine);
    expect(typeof hash).toBe('string');
    expect(hash.length).toBeGreaterThan(0);
  });

  test('case sensitive', () => {
    const hash1 = contentHash('Interface GigabitEthernet0/0');
    const hash2 = contentHash('interface GigabitEthernet0/0');
    expect(hash1).not.toBe(hash2);
  });

  test('handles special characters', () => {
    const hash1 = contentHash('ip access-list extended BLOCK_RFC1918');
    const hash2 = contentHash('ip access-list extended BLOCK_RFC1918');
    expect(hash1).toBe(hash2);
  });

  test('stability across multiple calls', () => {
    // Test that the hash function is deterministic
    const input = 'service password-encryption';
    const hashes = new Set<string>();

    for (let i = 0; i < 100; i++) {
      hashes.add(contentHash(input));
    }

    expect(hashes.size).toBe(1); // All hashes should be identical
  });
});

// =============================================================================
// truncateForPreview Tests
// =============================================================================

describe('truncateForPreview', () => {
  test('returns unchanged text when under max length', () => {
    const short = 'no ip domain-lookup';
    expect(truncateForPreview(short)).toBe(short);
  });

  test('trims leading whitespace', () => {
    const text = '  no ip domain-lookup';
    expect(truncateForPreview(text)).toBe('no ip domain-lookup');
  });

  test('trims trailing whitespace', () => {
    const text = 'no ip domain-lookup  ';
    expect(truncateForPreview(text)).toBe('no ip domain-lookup');
  });

  test('truncates long text with ellipsis', () => {
    const longText = 'a'.repeat(100);
    const result = truncateForPreview(longText);
    expect(result.length).toBe(MAX_PREVIEW_LENGTH);
    expect(result.endsWith('...')).toBe(true);
  });

  test('respects custom max length', () => {
    const text = 'This is a test string for truncation';
    const result = truncateForPreview(text, 20);
    expect(result.length).toBe(20);
    expect(result.endsWith('...')).toBe(true);
  });

  test('handles exact max length', () => {
    const text = 'a'.repeat(MAX_PREVIEW_LENGTH);
    const result = truncateForPreview(text);
    expect(result.length).toBe(MAX_PREVIEW_LENGTH);
    expect(result.endsWith('...')).toBe(false); // No truncation needed
  });

  test('handles empty string', () => {
    expect(truncateForPreview('')).toBe('');
  });

  test('handles whitespace-only string', () => {
    expect(truncateForPreview('   ')).toBe('');
  });
});

// =============================================================================
// Shared suppression file helpers (gecko#41)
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

describe('legacyToFileEntry', () => {
  test('file-level suppression becomes a whole-file entry', () => {
    const entry = legacyToFileEntry(
      { type: 'file', filePath: 'r1.cfg', ruleId: 'NET-1', timestamp: Date.UTC(2026, 0, 2) },
      'r1.cfg',
      'legacy'
    );
    expect(entry).toEqual({ ruleId: 'NET-1', file: 'r1.cfg', reason: 'legacy', created: '2026-01-02' });
  });

  test('line suppression becomes a match entry; a truncated preview is cut to whole words', () => {
    const entry = legacyToFileEntry(
      {
        type: 'line',
        filePath: 'r1.cfg',
        ruleId: 'NET-1',
        timestamp: 0,
        contentHash: 'x',
        lineText: 'snmp-server community verylongstring...',
      },
      'r1.cfg',
      'legacy'
    );
    // "verylongstring" may itself be truncated, and match does not split words.
    expect(entry?.match).toBe('snmp-server community');
    // The produced entry validates against the shared schema.
    expect(() => loadSuppressionFile(formatSuppressionFile(entry ? [entry] : []))).not.toThrow();
  });

  test('line suppression without preview text cannot be migrated', () => {
    expect(
      legacyToFileEntry({ type: 'line', filePath: 'r1.cfg', ruleId: 'NET-1', timestamp: 0 }, 'r1.cfg', 'x')
    ).toBeNull();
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

describe('planLegacyMigration', () => {
  const target = (s: { filePath: string }) => ({
    suppressionFile: SFILE,
    absPath: pathJoin(ROOT, s.filePath),
  });

  test('converts line and file suppressions, dedupes and skips unmigratable ones', () => {
    const plan = planLegacyMigration(
      [
        { type: 'file', filePath: 'configs/r1.cfg', ruleId: 'NET-1', timestamp: 0 },
        { type: 'file', filePath: 'configs/r1.cfg', ruleId: 'NET-1', timestamp: 1 },
        { type: 'line', filePath: 'configs/r1.cfg', ruleId: 'NET-2', timestamp: 0, contentHash: 'h', lineText: 'enable password x' },
        { type: 'line', filePath: 'configs/r1.cfg', ruleId: 'NET-3', timestamp: 0, contentHash: 'h' },
      ],
      target,
      'migrated'
    );
    expect(plan.migrated).toHaveLength(3);
    expect(plan.skipped.map((s) => s.ruleId)).toEqual(['NET-3']);
    const entries = plan.entries.get(SFILE) ?? [];
    expect(entries.map((e) => [e.ruleId, e.file, e.match])).toEqual([
      ['NET-1', 'configs/r1.cfg', undefined],
      ['NET-2', 'configs/r1.cfg', 'enable password x'],
    ]);
    // The planned file is valid for the CLI.
    expect(() => loadSuppressionFile(formatSuppressionFile(entries))).not.toThrow();
  });

  test('files outside the suppression file directory or without a target are skipped', () => {
    const plan = planLegacyMigration(
      [
        { type: 'file', filePath: '../outside.cfg', ruleId: 'NET-1', timestamp: 0 },
        { type: 'file', filePath: 'r1.cfg', ruleId: 'NET-1', timestamp: 0 },
      ],
      (s) => (s.filePath === 'r1.cfg' ? undefined : target(s)),
      'x'
    );
    expect(plan.migrated).toHaveLength(0);
    expect(plan.skipped).toHaveLength(2);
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
