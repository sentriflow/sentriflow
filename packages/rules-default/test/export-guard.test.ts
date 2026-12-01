// Decision 0002 point 2: every rule defined in rules-default runs by default.
// A rule exported from any module under src/ must be reachable from
// `allRules`, or be listed in EXCLUDED_RULES with one of the two reasons the
// decision allows. A wrong rule is fixed or deleted, never hidden here.
// The target size of EXCLUDED_RULES is zero.

import { describe, expect, test } from 'bun:test';
import { allRules } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';

type Exclusion =
    | { reason: 'corpus-false-positives'; /** Issue tracking the fix. */ issue: number }
    | { reason: 'not-applicable-to-vendor-mapping'; detail: string };

const EXCLUDED_RULES: Record<string, Exclusion> = {};

describe('Every defined rule is exported (decision 0002)', () => {
    const shipped = new Set(allRules.map((r) => r.id));

    test('every exported IRule is in allRules or explicitly excluded', async () => {
        const unreachable = (await collectAllExportedRules())
            .map((r) => r.id)
            .filter((id) => !shipped.has(id) && !(id in EXCLUDED_RULES))
            .sort();
        expect(unreachable).toEqual([]); // add the rule to its all<Vendor>Rules array
    });

    test('EXCLUDED_RULES entries are defined, not shipped, and give a reason', async () => {
        const defined = new Set((await collectAllExportedRules()).map((r) => r.id));
        for (const [id, exclusion] of Object.entries(EXCLUDED_RULES)) {
            expect({ id, defined: defined.has(id), shipped: shipped.has(id) }).toEqual({
                id,
                defined: true,
                shipped: false,
            });
            if (exclusion.reason === 'corpus-false-positives') expect(exclusion.issue).toBeGreaterThan(0);
            else expect(exclusion.detail.length).toBeGreaterThan(0);
        }
    });
});
