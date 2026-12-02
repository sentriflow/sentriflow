import { describe, expect, test } from 'bun:test';
import { diagnosticCode } from '../src/services/diagnosticCode';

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
});
