/**
 * removed-rules.yaml (gecko#60) must list exactly the rule ids that shipped in a
 * release and are no longer in the engine, each with a valid release and
 * replacement.
 */
import { describe, it, expect } from 'bun:test';
import { allRules } from '@sentriflow/rules-default';
import { loadContent } from '../../scripts/site-data/content';
import { releaseTags, ruleHistory } from '../../scripts/site-data/history';

const REPO = process.cwd();

describe('removed-rules.yaml', () => {
    const tags = releaseTags(REPO);
    if (tags.length === 0) throw new Error('No cli-v* tags found: run git fetch --tags');

    const history = ruleHistory(REPO);
    const active = new Set(allRules.map((r) => r.id));
    const removed = loadContent('packages/rules-default/content').removed;
    const versions = new Set(tags.map((t) => t.version));

    it('lists exactly the released ids that are no longer active', () => {
        const expected = [...history.released].filter((id) => !active.has(id)).sort();
        expect(removed.map((r) => r.id).sort()).toEqual(expected);
    });

    it('names an existing rule as the replacement', () => {
        for (const r of removed) {
            if (r.replacedBy !== undefined) expect(active.has(r.replacedBy)).toBe(true);
        }
    });

    it('records a release version for removedIn', () => {
        for (const r of removed) expect(versions.has(r.removedIn)).toBe(true);
    });

    it('is not shown as removed in a release that still shipped it', () => {
        for (const r of removed) {
            const first = history.firstRelease.get(r.id);
            expect(first).toBeDefined();
            expect(Bun.semver.order(r.removedIn, first as string)).toBe(1);
        }
    });
});
