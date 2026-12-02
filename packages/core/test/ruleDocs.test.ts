import { describe, expect, test } from 'bun:test';
import { RULE_DOCS_BASE, ruleDocsUrl } from '../src';

describe('ruleDocsUrl', () => {
  test('builds the permanent address for built-in ids', () => {
    expect(RULE_DOCS_BASE).toBe('https://www.sentriflow.com.au/rules/');
    expect(ruleDocsUrl('CISCO-SEC-001')).toBe('https://www.sentriflow.com.au/rules/CISCO-SEC-001/');
  });

  test('rejects ids that are not built-in shaped', () => {
    expect(ruleDocsUrl('corp/../x')).toBeUndefined();
    expect(ruleDocsUrl('my-rule')).toBeUndefined();
    expect(ruleDocsUrl('')).toBeUndefined();
    expect(ruleDocsUrl('-ABC')).toBeUndefined();
    expect(ruleDocsUrl('ABC\n')).toBeUndefined();
  });
});
