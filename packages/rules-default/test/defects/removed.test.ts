// packages/rules-default/test/defects/removed.test.ts
// Rules from the rule defect register that could not fail are removed, and
// content/removed-rules.yaml records each with its replacement where one exists.

import { describe, expect, test } from 'bun:test';
import { join } from 'node:path';
import { loadContent } from '../../../../scripts/site-data/content';
import { allJsonRules, allRules } from '../../src/index';

const REPLACEMENTS: Record<string, string | undefined> = {
    'ARUWLC-WLAN-002': undefined,
    'HUAWEI-SSH-001': 'HUAWEI-SSH-002',
    'HUAWEI-AAA-002': undefined,
    'HUAWEI-OSPF-002': 'HUAWEI-OSPF-003',
    'ARI-SEC-001': 'ARISTA-MGMT-007',
    'ARISTA-MGMT-004': undefined,
    'JUN-SEC-001': undefined,
    'NOKIA-BGP-004': 'NOKIA-BGP-006',
    'FGT-PROF-003': 'FGT-POL-002',
    'NET-VLAN-001': undefined,
};

describe('rules that could not fail are removed', () => {
    const removed = loadContent(join(import.meta.dir, '../../content')).removed;
    const active = new Set([...allRules, ...allJsonRules].map((r) => r.id));

    for (const [id, replacedBy] of Object.entries(REPLACEMENTS)) {
        test(`${id} is gone and listed as removed in 0.14.0`, () => {
            expect(active.has(id)).toBe(false);
            const entry = removed.find((r) => r.id === id);
            expect(entry).toBeDefined();
            expect(entry?.removedIn).toBe('0.14.0');
            expect(entry?.replacedBy).toBe(replacedBy);
            if (replacedBy !== undefined) expect(active.has(replacedBy)).toBe(true);
        });
    }
});

describe('renamed rules', () => {
    const removed = loadContent(join(import.meta.dir, '../../content')).removed;
    const active = new Set([...allRules, ...allJsonRules].map((r) => r.id));

    test('JSON-CISCO-002 is renamed NET-ACCESS-005 in 0.14.0', () => {
        expect(active.has('JSON-CISCO-002')).toBe(false);
        expect(active.has('NET-ACCESS-005')).toBe(true);
        const entry = removed.find((r) => r.id === 'JSON-CISCO-002');
        expect(entry?.removedIn).toBe('0.14.0');
        expect(entry?.replacedBy).toBe('NET-ACCESS-005');
    });
});
