// Built-in rules link to https://www.sentriflow.com.au/rules/<RULE-ID>/;
// custom rule ids get no link even when they are shaped like a built-in id
// (gecko#60).

import { describe, expect, test } from 'bun:test';
import { ruleDocsUrl } from '@sentriflow/core';
import { allRules, builtInRuleDocsUrl, builtInRuleIds } from '../src/index';

describe('built-in rule documentation links', () => {
    test('every built-in rule id yields a URL from ruleDocsUrl', () => {
        const missing = allRules.filter((rule) => ruleDocsUrl(rule.id) === undefined).map((rule) => rule.id);
        expect(missing).toEqual([]);
        for (const rule of allRules) {
            expect(builtInRuleDocsUrl(rule.id)).toBe(`https://www.sentriflow.com.au/rules/${rule.id}/`);
        }
    });

    test('the built-in id set is every rule in allRules', () => {
        expect(builtInRuleIds.size).toBe(new Set(allRules.map((rule) => rule.id)).size);
        expect(builtInRuleIds.has('CISCO-SEC-001')).toBe(true);
    });

    test('a custom id shaped like a built-in one gets no link', () => {
        expect(ruleDocsUrl('ACME-SEC-001')).toBe('https://www.sentriflow.com.au/rules/ACME-SEC-001/');
        expect(builtInRuleIds.has('ACME-SEC-001')).toBe(false);
        expect(builtInRuleDocsUrl('ACME-SEC-001')).toBeUndefined();
        expect(builtInRuleDocsUrl('my-rule')).toBeUndefined();
    });
});
