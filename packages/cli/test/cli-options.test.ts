import { describe, expect, test } from 'bun:test';
import type { RuleResult } from '@sentriflow/core';
import {
  FAIL_ON_LEVELS,
  OUTPUT_FORMATS,
  parseFailOn,
  parseFormat,
  LIST_FORMATS,
  parseListFormat,
  shouldFail,
  normalizeExtensions,
  resolveVersion,
} from '../src/cliOptions';

const r = (level: RuleResult['level'], passed = false): RuleResult =>
  ({ ruleId: 'X', passed, message: 'm', level, nodeId: 'n' }) as RuleResult;

describe('--fail-on threshold', () => {
  test('levels list', () => {
    expect([...FAIL_ON_LEVELS]).toEqual(['error', 'warning', 'info', 'never']);
  });

  test('error: only errors fail', () => {
    expect(shouldFail([r('info'), r('warning')], 'error')).toBe(false);
    expect(shouldFail([r('info'), r('error')], 'error')).toBe(true);
  });

  test('warning: warnings and errors fail', () => {
    expect(shouldFail([r('info')], 'warning')).toBe(false);
    expect(shouldFail([r('warning')], 'warning')).toBe(true);
    expect(shouldFail([r('error')], 'warning')).toBe(true);
  });

  test('info: any failure fails', () => {
    expect(shouldFail([r('info')], 'info')).toBe(true);
    expect(shouldFail([], 'info')).toBe(false);
  });

  test('never: never fails', () => {
    expect(shouldFail([r('error')], 'never')).toBe(false);
  });

  test('passed results never fail', () => {
    expect(shouldFail([r('error', true)], 'info')).toBe(false);
  });

  test('parseFailOn validates and is case-insensitive', () => {
    expect(parseFailOn('Warning')).toBe('warning');
    expect(() => parseFailOn('bogus')).toThrow();
  });
});

describe('--format', () => {
  test('formats list', () => {
    expect([...OUTPUT_FORMATS]).toEqual(['json', 'human', 'sarif']);
  });

  test('parseFormat accepts the known formats, case-insensitively', () => {
    expect(parseFormat('json')).toBe('json');
    expect(parseFormat('HUMAN')).toBe('human');
    expect(parseFormat(' sarif ')).toBe('sarif');
  });

  test('parseFormat rejects unknown formats and names the allowed ones', () => {
    expect(() => parseFormat('xml')).toThrow(
      "Invalid --format value 'xml'. Expected one of: json, human, sarif"
    );
  });
});

describe('--list-format', () => {
  test('formats list', () => {
    expect([...LIST_FORMATS]).toEqual(['table', 'json', 'csv']);
  });

  test('parseListFormat accepts the known formats, case-insensitively', () => {
    expect(parseListFormat('table')).toBe('table');
    expect(parseListFormat('JSON')).toBe('json');
    expect(parseListFormat(' Csv ')).toBe('csv');
  });

  test('parseListFormat rejects unknown formats and names the allowed ones', () => {
    expect(() => parseListFormat('xml')).toThrow(
      "Invalid --list-format value 'xml'. Expected one of: table, json, csv"
    );
  });
});

describe('--extensions normalisation', () => {
  test('accepts with or without dot, any case, trims, drops empties', () => {
    expect(normalizeExtensions('.cfg, TXT,.Conf,,')).toEqual(['cfg', 'txt', 'conf']);
    expect(normalizeExtensions('cfg')).toEqual(['cfg']);
  });
});

describe('version fallback', () => {
  test('uses injected version when defined', () => {
    expect(resolveVersion('9.9.9')).toBe('9.9.9');
  });
  test('falls back to package.json when undefined', () => {
    expect(resolveVersion(undefined)).toMatch(/^\d+\.\d+\.\d+/);
  });
});
