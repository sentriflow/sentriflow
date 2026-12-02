import { describe, expect, test } from 'bun:test';
import { diagnosticCode, ruleIdOf } from '../src/services/diagnosticCode';

describe('diagnosticCode', () => {
  test('built-in id links to its rule page', () => {
    expect(diagnosticCode('CISCO-SEC-001')).toEqual({
      value: 'CISCO-SEC-001',
      target: 'https://www.sentriflow.com.au/rules/CISCO-SEC-001/',
    });
  });

  test('rejected id stays a plain string', () => {
    expect(diagnosticCode('my-rule')).toBe('my-rule');
    expect(diagnosticCode('corp/../x')).toBe('corp/../x');
  });

  test('custom rule id shaped like a built-in one stays a plain string', () => {
    expect(diagnosticCode('ACME-SEC-001')).toBe('ACME-SEC-001');
  });
});

describe('ruleIdOf', () => {
  test('round-trips linked and plain codes', () => {
    expect(ruleIdOf(diagnosticCode('CISCO-SEC-001'))).toBe('CISCO-SEC-001');
    expect(ruleIdOf('my-rule')).toBe('my-rule');
    expect(ruleIdOf(undefined)).toBeUndefined();
    expect(ruleIdOf({ value: 5 })).toBeUndefined();
    expect(ruleIdOf(null)).toBeUndefined();
  });
});
