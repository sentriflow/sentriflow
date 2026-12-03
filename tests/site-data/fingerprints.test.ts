/**
 * Content fingerprints (gecko#60 review I6): a rule page's `checks` and `why`
 * describe the rule's code. packages/rules-default/content/fingerprints.json
 * records a hash of that code's source text (the rule object and its same-file
 * helpers, CRLF read as LF) and of its example findings for every rule whose
 * content has `checks` or `why`; when the code moves, the hash does too, and
 * this test asks for the text to be re-read.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadContent } from '../../scripts/site-data/content';
import type { Content } from '../../scripts/site-data/content';
import { loadEngine } from '../../scripts/site-data/engine';
import { compareFingerprints, computeFingerprints, FINGERPRINTS_FILE, matchBrace, ruleSourceParts } from '../../scripts/site-data/fingerprints';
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

    const IOS = 'packages/rules-default/src/cisco/ios-rules.ts';
    /** A source reader that rewrites one file. */
    const editing = (file: string, edit: (text: string) => string) => (path: string): string => {
        const text = readFileSync(path, 'utf8');
        return path.endsWith(file) ? edit(text) : text;
    };

    it('name a rule whose source changed as possibly stale', () => {
        const read = editing(IOS, (t) => t.replace("message: 'CDP is disabled globally.'", "message: 'CDP is off globally.'"));
        expect(compareFingerprints(committed, computeFingerprints(engine, content, read))).toEqual([
            'content for NET-SVC-005 may be stale: re-read checks/why against the code, then update the fingerprint (bun scripts/site-data/fingerprints.ts --write)',
        ]);
    });

    it('name a rule whose same-file helper changed as possibly stale', () => {
        // isCdpDisabledGlobally is a module-level helper only NET-SVC-005 calls.
        const read = editing(IOS, (t) => t.replace("return statements.has(nxos ? 'no cdp enable' : 'no cdp run');", "return statements.has(nxos ? 'no cdp run' : 'no cdp enable');"));
        expect(compareFingerprints(committed, computeFingerprints(engine, content, read)).map((p) => p.split(':')[0])).toEqual(['content for NET-SVC-005 may be stale']);
    });

    it('give the same fingerprints for CRLF and LF source files', () => {
        const crlf = (path: string): string => readFileSync(path, 'utf8').replace(/\r?\n/g, '\r\n');
        expect(computeFingerprints(engine, content, crlf)).toEqual(computeFingerprints(engine, content));
        const text = readFileSync(join(ROOT, IOS), 'utf8');
        expect(ruleSourceParts(text.replace(/\r?\n/g, '\r\n'), 'NET-SVC-006')).toEqual(ruleSourceParts(text, 'NET-SVC-006'));
    });

    it('read the rule object and the helpers it names from the source file', () => {
        const parts = ruleSourceParts(readFileSync(join(ROOT, IOS), 'utf8'), 'NET-SVC-006');
        expect(parts?.source.startsWith('{')).toBe(true);
        expect(parts?.source.endsWith('}')).toBe(true);
        expect(parts?.source).toContain("id: 'NET-SVC-006'");
        expect(parts?.source).not.toContain("id: 'NET-SVC-005'");
        expect(parts?.helpers.map(([name]) => name)).toEqual(expect.arrayContaining(['LLDP_UNKNOWN_NOTE', 'globalStatementsOf', 'lldpGlobalState']));
    });

    it('match braces past strings, templates, comments and regex literals', () => {
        const text = "x = { a: '}', b: `${'{'}}`, c: /\\}/, // }\n d: { e: \"{\" } };";
        expect(text.slice(0, matchBrace(text, 4))).toBe(text.slice(0, -1));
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
