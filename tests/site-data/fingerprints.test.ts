/**
 * Content fingerprints (gecko#60 review I6): a rule page's `checks` and `why`
 * describe the rule's code. packages/rules-default/content/fingerprints.json
 * records a hash of that code and of its example findings for every rule whose
 * content has `checks` or `why`; when the code moves, the hash does too, and
 * this test asks for the text to be re-read.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { IRule } from '@sentriflow/core';
import { loadContent } from '../../scripts/site-data/content';
import type { Content } from '../../scripts/site-data/content';
import { loadEngine } from '../../scripts/site-data/engine';
import { compareFingerprints, computeFingerprints, FINGERPRINTS_FILE } from '../../scripts/site-data/fingerprints';
import type { Engine } from '../../scripts/site-data/types';

const ROOT = resolve(import.meta.dir, '../..');

let engine: Engine;
let content: Content;
let committed: Record<string, string>;

beforeAll(async () => {
    engine = await loadEngine(ROOT);
    content = loadContent(join(ROOT, 'packages/rules-default/content'));
    committed = JSON.parse(readFileSync(join(ROOT, FINGERPRINTS_FILE), 'utf8')) as Record<string, string>;
});

describe('content fingerprints', () => {
    it('match the code and example findings of every rule with checks or why', () => {
        expect(compareFingerprints(committed, computeFingerprints(engine, content))).toEqual([]);
    });

    it('cover exactly the rules whose content has checks or why', () => {
        const ids = [...content.rules.entries()].filter(([, c]) => c.checks !== undefined || c.why !== undefined).map(([id]) => id).sort();
        expect(Object.keys(committed)).toEqual(ids);
    });

    it('name a rule whose check changed as possibly stale', () => {
        const id = 'NET-SVC-005';
        const changed: IRule[] = engine.rules.map((r) =>
            r.id === id ? { ...r, check: (node, ctx) => ({ ...r.check(node, ctx), message: 'changed' }) } : r,
        );
        const problems = compareFingerprints(committed, computeFingerprints({ ...engine, rules: changed }, content));
        expect(problems).toEqual([`content for ${id} may be stale: re-read checks/why against the code, then update the fingerprint (bun scripts/site-data/fingerprints.ts --write)`]);
    });

    it('name a rule whose example findings changed as possibly stale', () => {
        const id = 'NET-SEC-001';
        const ex = engine.examples[id];
        if (!ex) throw new Error(`no example for ${id}`);
        const examples = { ...engine.examples, [id]: { ...ex, fail: `${ex.fail}line vty 5 15\n password 7 070C285F4D06\n` } };
        const problems = compareFingerprints(committed, computeFingerprints({ ...engine, examples }, content));
        expect(problems).toHaveLength(1);
        expect(problems[0]).toContain(`content for ${id} may be stale`);
    });

    it('name a rule with checks or why but no fingerprint, and a fingerprint without content', () => {
        const { 'NET-SEC-001': _dropped, ...rest } = committed;
        expect(compareFingerprints({ ...rest, 'GHOST-001': 'x' }, computeFingerprints(engine, content))).toEqual([
            'content for NET-SEC-001 has no fingerprint (bun scripts/site-data/fingerprints.ts --write)',
            'fingerprint for GHOST-001 has no rule with checks or why: remove it (bun scripts/site-data/fingerprints.ts --write)',
        ]);
    });
});
