// Rule IDs are the public contract for disabling rules, SARIF output, and
// result attribution. Two rules sharing an ID silently merge in all of them.
//
// Not every exported rule is registered in `allRules` (some are exported for
// direct use), so this checks every IRule-shaped export under src/ (see helper).

import { describe, expect, test } from 'bun:test';
import { allRules } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';

describe('Rule ID uniqueness', () => {
    test('every exported rule (TS + JSON) has a unique ID', async () => {
        const rules = await collectAllExportedRules();
        expect(rules.length).toBeGreaterThanOrEqual(allRules.length);
        const byId = new Map<string, number>();
        for (const rule of rules) byId.set(rule.id, (byId.get(rule.id) ?? 0) + 1);
        const duplicates = [...byId.entries()].filter(([, n]) => n > 1).map(([id]) => id);
        expect(duplicates).toEqual([]);
    });

    test('collection covers JSON rules and unregistered exports', async () => {
        const ids = new Set((await collectAllExportedRules()).map((r) => r.id));
        expect(ids.has('JSON-JUNOS-001')).toBe(true);
        expect(ids.has('NET-ROUTE-005')).toBe(true);
    });
});
