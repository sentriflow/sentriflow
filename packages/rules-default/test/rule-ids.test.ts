// Rule IDs are the public contract for disabling rules, SARIF output, and
// result attribution. Two rules sharing an ID silently merge in all of them.
//
// Not every exported rule is registered in `allRules` (some are exported for
// direct use), so this collects every IRule-shaped export from every module
// under src/ (TS rule files and the compiled JSON rules) and checks the lot.

import { describe, expect, test } from 'bun:test';
import { Glob } from 'bun';
import { join } from 'path';
import type { IRule } from '@sentriflow/core';
import { allRules } from '../src/index';

const isRule = (v: unknown): v is IRule =>
    typeof v === 'object' &&
    v !== null &&
    typeof (v as { id?: unknown }).id === 'string' &&
    typeof (v as { check?: unknown }).check === 'function';

const collectAllExportedRules = async (): Promise<IRule[]> => {
    const srcDir = join(import.meta.dir, '..', 'src');
    const found = new Set<IRule>(allRules);
    for await (const file of new Glob('**/*.ts').scan(srcDir)) {
        const mod = (await import(join(srcDir, file))) as Record<string, unknown>;
        for (const value of Object.values(mod)) {
            if (isRule(value)) found.add(value);
            else if (Array.isArray(value)) for (const item of value) if (isRule(item)) found.add(item);
        }
    }
    return [...found];
};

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
