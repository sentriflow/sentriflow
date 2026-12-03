/**
 * Content fingerprints (gecko#60 review I6): a rule page's `checks` and `why`
 * describe the rule's code. packages/rules-default/content/fingerprints.json
 * records a hash of that code's source text (the rule object, its same-file
 * helpers and the helpers it imports from other files, CRLF read as LF) and of
 * its example findings for every rule whose
 * content has `checks` or `why`; when the code moves, the hash does too, and
 * this test asks for the text to be re-read.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadContent } from '../../scripts/site-data/content';
import type { Content } from '../../scripts/site-data/content';
import { loadEngine } from '../../scripts/site-data/engine';
import {
    compareFingerprints,
    computeFingerprints,
    externalDefinitions,
    FINGERPRINTS_FILE,
    matchBrace,
    resolveModule,
    ruleSourceParts,
    unfollowedImports,
} from '../../scripts/site-data/fingerprints';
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

    it('name a rule whose imported core helper changed as possibly stale', () => {
        const read = editing('packages/core/src/helpers/cumulus/helpers.ts', (t) => t.replace(/(export const isBondInterface[^\n]*\n)/, '$1  // edited\n'));
        const problems = compareFingerprints(committed, computeFingerprints(engine, content, read)).map((p) => p.split(':')[0] ?? p);
        expect(problems).toContain('content for CUM-BOND-001 may be stale');
        expect(problems.every((p) => p.startsWith('content for CUM-'))).toBe(true);
    });

    it('leave rules alone when an unrelated helper changes', () => {
        // isDisabled is the first definition in the Juniper helpers (the export at the top is a re-export).
        const JUNIPER = 'packages/core/src/helpers/juniper/helpers.ts';
        const edit = (t: string): string => t.replace(/(export const isDisabled[^\n]*\n)/, '$1  // edited\n');
        const original = readFileSync(join(ROOT, JUNIPER), 'utf8');
        expect(edit(original)).not.toBe(original);
        const problems = compareFingerprints(committed, computeFingerprints(engine, content, editing(JUNIPER, edit))).map((p) => p.split(':')[0] ?? p);
        expect(problems.filter((p) => p.startsWith('content for CUM-'))).toEqual([]);
        // JUN-DATA-002 calls isDisabled and has a fingerprint, so the edit is seen.
        expect(problems).toContain('content for JUN-DATA-002 may be stale');
        expect(problems.every((p) => p.startsWith('content for JUN-'))).toBe(true);
    });

    it('name a JSON rule whose core helper changed as possibly stale', () => {
        // JSON-JUNOS-002's expr is juniper.hasTelnetService(juniper.findStanza(node, 'services')).
        const JUNIPER = 'packages/core/src/helpers/juniper/helpers.ts';
        const edit = (t: string): string => t.replace(/(export const hasTelnetService[^\n]*\n)/, '$1  // edited\n');
        const original = readFileSync(join(ROOT, JUNIPER), 'utf8');
        expect(edit(original)).not.toBe(original);
        const problems = compareFingerprints(committed, computeFingerprints(engine, content, editing(JUNIPER, edit))).map((p) => p.split(':')[0] ?? p);
        expect(problems).toContain('content for JSON-JUNOS-002 may be stale');
        expect(problems.every((p) => p.startsWith('content for JUN-') || p.startsWith('content for JSON-JUNOS-'))).toBe(true);
    });

    it('follow a re-export chain to the defining file', () => {
        const keys = externalDefinitions(join(ROOT, 'packages/rules-default/src/cumulus/cumulus-rules.ts'), ['locOf'], (p) => readFileSync(p, 'utf8'), ROOT).map(([k]) => k);
        expect(keys).toContain('packages/core/src/helpers/common/locations.ts#locOf');
    });

    it('follow a rules-default helper in another file, and what it names', () => {
        const keys = externalDefinitions(join(ROOT, 'packages/rules-default/src/aruba/common-rules.ts'), ['failAbsent'], (p) => readFileSync(p, 'utf8'), ROOT).map(([k]) => k);
        expect(keys).toEqual(
            expect.arrayContaining([
                'packages/rules-default/src/aruba/ported-shared.ts#failAbsent',
                'packages/rules-default/src/aruba/ported-shared.ts#failAt',
                'packages/rules-default/src/common/secret-storage.ts#maskSecretLine',
            ]),
        );
    });

    /** An in-memory source tree under /v. */
    const tree = (files: Record<string, string>) => ({
        read: (p: string): string => {
            const text = files[p];
            if (text === undefined) throw new Error(`no file ${p}`);
            return text;
        },
        exists: (p: string): boolean => p in files,
    });

    it('read aliased imports over several lines and skip type-only ones', () => {
        const { read, exists } = tree({
            '/v/a.ts': "import {\n  x as y,\n  type T,\n} from './b';\nexport const r = y;",
            '/v/b.ts': 'export const x = 1;\nexport type T = number;',
        });
        expect(externalDefinitions('/v/a.ts', ['y', 'T'], read, '/v', exists)).toEqual([['b.ts#x', 'export const x = 1;']]);
    });

    it('stop at export cycles', () => {
        const { read, exists } = tree({
            '/v/a.ts': "export * from './b';",
            '/v/b.ts': "export * from './a';",
            '/v/c.ts': "import { z } from './a';",
        });
        expect(externalDefinitions('/v/c.ts', ['z'], read, '/v', exists)).toEqual([]);
    });

    it('resolve relative, index and @sentriflow/core specifiers, and nothing else', () => {
        const from = join(ROOT, 'packages/rules-default/src/cumulus/cumulus-rules.ts');
        expect(resolveModule(from, '../common/secret-storage', ROOT)).toBe(join(ROOT, 'packages/rules-default/src/common/secret-storage.ts'));
        expect(resolveModule(from, '../aruba', ROOT)).toBe(join(ROOT, 'packages/rules-default/src/aruba/index.ts'));
        expect(resolveModule(from, '@sentriflow/core', ROOT)).toBe(join(ROOT, 'packages/core/src/index.ts'));
        expect(resolveModule(from, '@sentriflow/core/helpers/cumulus', ROOT)).toBe(join(ROOT, 'packages/core/src/helpers/cumulus/index.ts'));
        for (const spec of ['node:fs', 'yaml', './cisco-json-rules.json', '@sentriflow/core/suppressions/schema.json']) expect(resolveModule(from, spec, ROOT)).toBeUndefined();
    });

    const rulesSources = (dir = join(ROOT, 'packages/rules-default/src')): string[] =>
        readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? rulesSources(join(dir, e.name)) : e.name.endsWith('.ts') ? [join(dir, e.name)] : []));

    it('no rules source file uses a namespace import', () => {
        const namespaced = rulesSources().filter((f) => /^import\s+\*\s+as\s/m.test(readFileSync(f, 'utf8')));
        expect(namespaced).toEqual([]);
    });

    it('follow every named import reachable from the rules sources to a definition', () => {
        expect(unfollowedImports(rulesSources(), (p) => readFileSync(p, 'utf8'), ROOT)).toEqual([]);
    });

    it('list a named import with no definition, and a default import', () => {
        const { read, exists } = tree({
            '/v/a.ts': "import { x } from './b';\nimport d from './c';\nimport data from './d.json';\nimport { readFileSync } from 'node:fs';",
            '/v/b.ts': 'const x = 1;\nexport { x };',
            '/v/c.ts': 'export default 1;',
        });
        expect(unfollowedImports(['/v/a.ts'], read, '/v', exists)).toEqual(["a.ts: default import from './c'", "a.ts: x from './b' has no definition"]);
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
