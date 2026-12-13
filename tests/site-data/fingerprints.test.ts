/**
 * Content fingerprints: a rule page's `checks` and `why`
 * describe the rule's code. packages/rules-default/content/fingerprints.json
 * records, for every rule whose content has `checks` or `why`, a hash of that
 * code's source text (the rule object, its same-file helpers and the helpers
 * it imports from other files, CRLF read as LF) and a hash of its results on
 * its own examples and on its vendors' test configurations. When the source
 * moves and the results do not, the page clears without a re-read; when the
 * results change, this test asks for the text to be re-read.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { loadContent } from '../../scripts/site-data/content';
import type { Content } from '../../scripts/site-data/content';
import { loadEngine } from '../../scripts/site-data/engine';
import type { IRule, RuleResult } from '@sentriflow/core';
import {
    behaviourDigest,
    cli,
    compareFingerprints,
    computeFingerprints,
    emptyEvidence,
    externalDefinitions,
    FINGERPRINTS_FILE,
    loadEvidence,
    matchBrace,
    resolveModule,
    ruleSourceParts,
    TEST_CONFIGURATION_ROOTS,
    testConfigurations,
    unfollowedImports,
    writeFingerprints,
} from '../../scripts/site-data/fingerprints';
import type { Evidence, Fingerprint } from '../../scripts/site-data/fingerprints';
import type { Engine } from '../../scripts/site-data/types';

const ROOT = resolve(import.meta.dir, '../..');

let engine: Engine;
let content: Content;
let committed: Record<string, Fingerprint>;
let evidence: Evidence;
let current: Record<string, Fingerprint>;
let empty: string[];

beforeAll(async () => {
    engine = await loadEngine(ROOT);
    content = loadContent(join(ROOT, 'packages/rules-default/content'));
    committed = JSON.parse(readFileSync(join(ROOT, FINGERPRINTS_FILE), 'utf8')) as Record<string, Fingerprint>;
    evidence = loadEvidence(engine);
    current = computeFingerprints(engine, content, undefined, evidence);
    empty = emptyEvidence(engine, content, evidence);
}, 30_000);

const CLEARED_HEADING = (n: number): string => `moved, cleared: ${n} rules whose source moved and whose findings did not; review them against the CHANGELOG`;
const STALE = (id: string): string =>
    `content for ${id} may be stale: its findings changed; re-read checks/why, then run bun scripts/site-data/fingerprints.ts --write --reread ${id}`;
const ruleById = (id: string): IRule => {
    const rule = engine.rules.find((r) => r.id === id);
    if (!rule) throw new Error(`no rule ${id}`);
    return rule;
};
/** `evidence`, with one rule's example or configuration results replaced. */
const changing = (
    id: string,
    change: { example?: (name: 'fail' | 'pass', results: RuleResult[]) => RuleResult[]; configuration?: (path: string, results: RuleResult[]) => RuleResult[] },
): Evidence => ({
    examples: (rule) => evidence.examples(rule).map((e) => (rule.id === id && change.example ? { ...e, results: change.example(e.name, e.results) } : e)),
    configurations: (rule) => evidence.configurations(rule).map((c) => (rule.id === id && change.configuration ? { ...c, results: change.configuration(c.path, c.results) } : c)),
});

describe('content fingerprints', () => {
    // Rebuilding fingerprints touches the full rule catalogue; the assertions
    // check content, while timing budgets run in dedicated tests.
    const catalogueTimeout = 15_000;

    it('the committed file matches', () => {
        const { stale, problems } = compareFingerprints(committed, current, empty);
        expect(stale).toEqual([]);
        expect(problems).toEqual([]);
    });

    it('record a source hash and a behaviour hash per rule', () => {
        for (const fp of Object.values(committed)) {
            expect(Object.keys(fp)).toEqual(['source', 'behaviour']);
            expect(fp.source).toMatch(/^[0-9a-f]{64}$/);
            expect(fp.behaviour).toMatch(/^[0-9a-f]{64}$/);
        }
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

    // An edited reader changes the source that is hashed, not the code that
    // runs, so these edits move the source hash and leave the behaviour hash.
    const sourceOnly = (read: (path: string) => string) => compareFingerprints(committed, computeFingerprints(engine, content, read, evidence), empty);

    it('a source edit of the rule object is seen as moved', () => {
        const read = editing(IOS, (t) => t.replace("message: 'CDP is disabled globally.'", "message: 'CDP is off globally.'"));
        expect(sourceOnly(read)).toEqual({ stale: [], moved: ['NET-SVC-005: source moved, behaviour unchanged'], problems: [] });
    }, catalogueTimeout);

    it('a source edit of a same-file helper is seen as moved', () => {
        // isCdpDisabledGlobally is a module-level helper only NET-SVC-005 calls.
        const read = editing(IOS, (t) => t.replace("return statements.has(nxos ? 'no cdp enable' : 'no cdp run');", "return statements.has(nxos ? 'no cdp run' : 'no cdp enable');"));
        expect(sourceOnly(read)).toEqual({ stale: [], moved: ['NET-SVC-005: source moved, behaviour unchanged'], problems: [] });
    }, catalogueTimeout);

    it('a source edit with unchanged findings is moved, not stale', () => {
        const read = editing('packages/core/src/helpers/cumulus/helpers.ts', (t) => t.replace(/(export const isBondInterface[^\n]*\n)/, '$1  // edited\n'));
        const { stale, moved, problems } = sourceOnly(read);
        expect(stale).toEqual([]);
        expect(problems).toEqual([]);
        expect(moved).toContain('CUM-BOND-001: source moved, behaviour unchanged');
        expect(moved.every((m) => m.startsWith('CUM-'))).toBe(true);
    }, catalogueTimeout);

    it('a changed finding is stale, whatever the source', () => {
        const changed = changing('NET-SVC-005', { example: (name, results) => (name === 'fail' ? results.map((r) => ({ ...r, message: `${r.message} (changed)` })) : results) });
        const now = computeFingerprints(engine, content, undefined, changed);
        expect(now['NET-SVC-005']?.source).toBe(current['NET-SVC-005']?.source);
        expect(now['NET-SVC-005']?.behaviour).not.toBe(current['NET-SVC-005']?.behaviour);
        expect(compareFingerprints(committed, now, empty)).toEqual({ stale: [STALE('NET-SVC-005')], moved: [], problems: [] });
    }, catalogueTimeout);

    it('a changed result on a vendor test configuration is stale', () => {
        // The first rule with checks or why that reports on a cisco-ios test configuration.
        const target = Object.keys(current)
            .map(ruleById)
            .flatMap((rule) => evidence.configurations(rule).filter((c) => c.path.includes('/fixtures/cisco-ios/') && c.results.length > 0).map((c) => ({ rule, path: c.path })))[0];
        if (!target) throw new Error('no rule reports on a cisco-ios test configuration');
        const changed = changing(target.rule.id, { configuration: (path, results) => (path === target.path ? results.map((r, i) => (i === 0 ? { ...r, passed: !r.passed } : r)) : results) });
        const others = Object.keys(current)
            .map(ruleById)
            .filter((rule) => rule.id !== target.rule.id && evidence.configurations(rule).some((c) => c.path === target.path && c.results.length > 0));
        // Other rules report on the same file; only the one whose result changed is stale.
        expect(others.length).toBeGreaterThan(0);
        expect(compareFingerprints(committed, computeFingerprints(engine, content, undefined, changed), empty)).toEqual({ stale: [STALE(target.rule.id)], moved: [], problems: [] });
    }, catalogueTimeout);

    it('the digest covers the pass example', () => {
        const rule = ruleById('NET-SVC-005');
        const before = behaviourDigest(rule, evidence).digest;
        const extra: RuleResult = { ruleId: rule.id, passed: true, level: 'info', nodeId: 'cdp run', message: 'extra', loc: { startLine: 0, endLine: 0 } };
        expect(behaviourDigest(rule, changing(rule.id, { example: (name, results) => (name === 'pass' ? [...results, extra] : results) })).digest).not.toBe(before);
        expect(behaviourDigest(rule, changing(rule.id, { example: (name, results) => (name === 'pass' ? results.map((r) => ({ ...r, level: 'error' as const })) : results) })).digest).not.toBe(
            before,
        );
        expect(evidence.examples(rule).find((e) => e.name === 'pass')?.results.length).toBeGreaterThan(0);
    });

    it('the digest covers the location, node id and level of a result', () => {
        const rule = ruleById('NET-SVC-005');
        const before = behaviourDigest(rule, evidence).digest;
        const edits: Array<(r: RuleResult) => RuleResult> = [
            (r) => ({ ...r, loc: r.loc ? { ...r.loc, startLine: r.loc.startLine + 1 } : { startLine: 1, endLine: 1 } }),
            (r) => ({ ...r, loc: r.loc ? { ...r.loc, endLine: r.loc.endLine + 1 } : { startLine: 0, endLine: 1 } }),
            (r) => ({ ...r, nodeId: `${r.nodeId} x` }),
            (r) => ({ ...r, level: r.level === 'info' ? 'warning' : 'info' }),
        ];
        for (const edit of edits) {
            expect(behaviourDigest(rule, changing(rule.id, { example: (name, results) => (name === 'fail' ? results.map(edit) : results) })).digest).not.toBe(before);
        }
    });

    it('the digest does not depend on the order configurations are read in', () => {
        const reversed: Evidence = { examples: (r) => [...evidence.examples(r)].reverse(), configurations: (r) => [...evidence.configurations(r)].reverse() };
        let compared = 0;
        for (const id of Object.keys(current)) {
            const rule = ruleById(id);
            if (evidence.configurations(rule).filter((c) => c.results.length > 0).length < 2) continue;
            expect(behaviourDigest(rule, reversed).digest).toBe(behaviourDigest(rule, evidence).digest);
            compared++;
        }
        expect(compared).toBeGreaterThan(0);
        expect(computeFingerprints(engine, content, undefined, loadEvidence(engine))).toEqual(current);
    }, 15_000);

    it('place every test configuration of the repository with its vendor', () => {
        const placed = testConfigurations(ROOT, engine.core);
        const vendorOf = new Map(placed.map((c) => [c.path, c.vendor]));
        const vendors = new Set(engine.core.getAvailableVendors());
        for (const { vendor } of placed) expect(vendors.has(vendor)).toBe(true);
        // By detection, by directory, by file name and by the table of files nothing else places.
        expect(vendorOf.get('packages/core/test/fixtures/cisco-ios/basic-interface.txt')).toBe('cisco-ios');
        expect(vendorOf.get('packages/core/test/fixtures/cumulus-nvue-yaml/startup-yaml.txt')).toBe('cumulus-linux');
        expect(vendorOf.get('packages/core/test/fixtures/sanitize/planted/cisco-nxos.txt')).toBe('cisco-nxos');
        expect(vendorOf.get('packages/core/test/fixtures/sanitize/planted/paloalto-panos-xml.txt')).toBe('paloalto-panos');
        expect(vendorOf.get('packages/rules-default/test/fixtures/vyos/snmp-public.conf')).toBe('vyos');
        expect(vendorOf.get('packages/rules-default/test/fixtures/aruba/aoscx-configured.cfg')).toBe('aruba-aoscx');
        expect(vendorOf.get('packages/rules-default/test/fixtures/valid-long.txt')).toBe('cisco-ios');
        expect(vendorOf.get('tests/fixtures/site/edge-rtr-01.cfg')).toBe('cisco-ios');
        expect(vendorOf.get('tests/fixtures/site/samples/cisco-nxos-core.cfg')).toBe('cisco-nxos');
        // Every file of the three trees is placed, except manifests and the platforms with no vendor.
        const walk = (dir: string): string[] =>
            readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));
        const left = TEST_CONFIGURATION_ROOTS.flatMap(walk).filter((p) => !vendorOf.has(p));
        expect(left.filter((p) => !/\.(json|ya?ml|md)$/.test(p) && !/\/fixtures\/cisco-(asa|iosxr)\//.test(p))).toEqual([]);
        expect(left.some((p) => p.includes('/cisco-asa/'))).toBe(true);
    });

    it('refuse a test configuration that belongs to no vendor', () => {
        const dir = mkdtempSync(join(tmpdir(), 'fingerprints-'));
        try {
            mkdirSync(join(dir, 'tests/fixtures/site'), { recursive: true });
            writeFileSync(join(dir, 'tests/fixtures/site/mystery.txt'), 'nothing any vendor writes\n');
            expect(() => testConfigurations(dir, engine.core)).toThrow('tests/fixtures/site/mystery.txt belongs to no vendor');
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });

    it('read the test configurations of each vendor the rule names, and every vendor for common', () => {
        const placed = testConfigurations(ROOT, engine.core);
        const paths = (id: string): string[] => evidence.configurations(ruleById(id)).map((c) => c.path);
        // NET-SVC-005 names cisco-ios and cisco-nxos.
        expect(paths('NET-SVC-005').sort()).toEqual(placed.filter((c) => c.vendor === 'cisco-ios' || c.vendor === 'cisco-nxos').map((c) => c.path));
        for (const root of TEST_CONFIGURATION_ROOTS) expect(paths('NET-SVC-005').some((p) => p.startsWith(`${root}/`))).toBe(true);
        const common = engine.rules.find((r) => r.vendor === 'common' || r.vendor === undefined);
        if (!common) throw new Error('no common rule');
        expect(new Set(paths(common.id))).toEqual(new Set(placed.map((c) => c.path)));
    });

    // The 0.16.0 release, replayed: the code before it (af8f142) and its own
    // (c8e333c), run on the same test configurations, flag as stale the 14
    // rules whose findings a by-hand comparison found changed, plus 21 rules
    // whose findings changed while their source did not, and clear the other
    // 128 rules whose source moved (see the moved, cleared list below). Four
    // of the 14 changed only on test configurations outside
    // packages/core/test/fixtures/<vendor id>/; these cases pin that the
    // evidence holds them.
    const REPLAYED: Array<[string, string]> = [
        ['NET-SEC-001', 'packages/rules-default/test/fixtures/valid-long.txt'],
        ['NXOS-SNMP-002', 'tests/fixtures/site/samples/cisco-nxos-core.cfg'],
        ['NXOS-SNMP-003', 'packages/core/test/fixtures/sanitize/planted/cisco-nxos.txt'],
    ];
    for (const [id, path] of REPLAYED) {
        it(`a changed node id on ${path} makes ${id} stale (0.16.0)`, () => {
            const results = evidence.configurations(ruleById(id)).find((c) => c.path === path)?.results ?? [];
            expect(results.length).toBeGreaterThan(0);
            // 0.16.0 changed the masked node id (`snmp-server community ****` became `snmp-server community public ****`).
            const changed = changing(id, { configuration: (p, rs) => (p === path ? rs.map((r) => ({ ...r, nodeId: `${r.nodeId} changed` })) : rs) });
            expect(compareFingerprints(committed, computeFingerprints(engine, content, undefined, changed), empty)).toEqual({ stale: [STALE(id)], moved: [], problems: [] });
        }, catalogueTimeout);
    }

    it('a VyOS file that detection placed as Junos makes JUN-SEC-002 stale (0.16.0)', () => {
        // Before 0.16.0, detection read this VyOS file as Junos, so the Junos rules ran on it.
        const path = 'packages/rules-default/test/fixtures/vyos/snmp-public.conf';
        const text = readFileSync(join(ROOT, path), 'utf8');
        const core: Engine['core'] = {
            ...engine.core,
            detectVendorWithConfidence: (t: string) =>
                t === text ? { vendor: engine.core.JuniperJunOSSchema, confidence: 'high', reason: 'test' } : engine.core.detectVendorWithConfidence(t),
        };
        const before = { ...engine, core };
        const old = loadEvidence(before);
        expect(old.configurations(ruleById('JUN-SEC-002')).find((c) => c.path === path)?.results.length).toBeGreaterThan(0);
        const then = computeFingerprints(before, content, undefined, old);
        const { stale } = compareFingerprints(then, current, empty);
        expect(stale).toContain(STALE('JUN-SEC-002'));
        expect(stale.every((m) => /content for (JUN|JSON-JUNOS|VYOS)-/.test(m))).toBe(true);
    }, 30_000);

    it('leave rules alone when an unrelated helper changes', () => {
        // isDisabled is the first definition in the Juniper helpers (the export at the top is a re-export).
        const JUNIPER = 'packages/core/src/helpers/juniper/helpers.ts';
        const edit = (t: string): string => t.replace(/(export const isDisabled[^\n]*\n)/, '$1  // edited\n');
        const original = readFileSync(join(ROOT, JUNIPER), 'utf8');
        expect(edit(original)).not.toBe(original);
        const { stale, moved } = sourceOnly(editing(JUNIPER, edit));
        expect(stale).toEqual([]);
        // JUN-DATA-002 calls isDisabled and has a fingerprint, so the edit is seen.
        expect(moved).toContain('JUN-DATA-002: source moved, behaviour unchanged');
        expect(moved.every((m) => m.startsWith('JUN-'))).toBe(true);
    }, catalogueTimeout);

    it('see a JSON rule whose core helper changed', () => {
        // JSON-JUNOS-002's expr is juniper.hasTelnetService(juniper.findStanza(node, 'services')).
        const JUNIPER = 'packages/core/src/helpers/juniper/helpers.ts';
        const edit = (t: string): string => t.replace(/(export const hasTelnetService[^\n]*\n)/, '$1  // edited\n');
        const original = readFileSync(join(ROOT, JUNIPER), 'utf8');
        expect(edit(original)).not.toBe(original);
        const { stale, moved } = sourceOnly(editing(JUNIPER, edit));
        expect(stale).toEqual([]);
        expect(moved).toContain('JSON-JUNOS-002: source moved, behaviour unchanged');
        expect(moved.every((m) => m.startsWith('JUN-') || m.startsWith('JSON-JUNOS-'))).toBe(true);
    }, catalogueTimeout);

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
        expect(computeFingerprints(engine, content, crlf, evidence)).toEqual(current);
        const text = readFileSync(join(ROOT, IOS), 'utf8');
        expect(ruleSourceParts(text.replace(/\r?\n/g, '\r\n'), 'NET-SVC-006')).toEqual(ruleSourceParts(text, 'NET-SVC-006'));
    }, catalogueTimeout);

    it('read the rule object and the helpers it names from the source file', () => {
        const parts = ruleSourceParts(readFileSync(join(ROOT, IOS), 'utf8'), 'NET-SVC-006');
        expect(parts?.source.startsWith('{')).toBe(true);
        expect(parts?.source.endsWith('}')).toBe(true);
        expect(parts?.source).toContain("id: 'NET-SVC-006'");
        expect(parts?.source).not.toContain("id: 'NET-SVC-005'");
        expect(parts?.helpers.map(([name]) => name)).toEqual(expect.arrayContaining(['LLDP_UNKNOWN_NOTE', 'globalStatementsFact', 'lldpGlobalState']));
    });

    it('match braces past strings, templates, comments and regex literals', () => {
        const text = "x = { a: '}', b: `${'{'}}`, c: /\\}/, // }\n d: { e: \"{\" } };";
        expect(text.slice(0, matchBrace(text, 4))).toBe(text.slice(0, -1));
    });

    it('name a rule whose example findings changed as stale', () => {
        const id = 'NET-SEC-001';
        const ex = engine.examples[id];
        if (!ex) throw new Error(`no example for ${id}`);
        const examples = { ...engine.examples, [id]: { ...ex, fail: `${ex.fail}line vty 5 15\n password 7 070C285F4D06\n` } };
        const changed = { ...engine, examples };
        const now = computeFingerprints(changed, content, undefined, loadEvidence(changed));
        expect(now[id]?.source).toBe(current[id]?.source);
        expect(compareFingerprints(committed, now, empty)).toEqual({ stale: [STALE(id)], moved: [], problems: [] });
    }, 15_000);

    it('name a committed entry that is not a fingerprint as stale', () => {
        const id = 'NET-SEC-001';
        const message = `content for ${id} may be stale: its committed entry is not a {source, behaviour} fingerprint; re-read checks/why, then run bun scripts/site-data/fingerprints.ts --write --reread ${id}`;
        for (const entry of ['bce2639455044581f24c5e89a6121618d9dd1efceab16d045a5aed5ee5f97cbb', null, { source: current[id]?.source }, { behaviour: current[id]?.behaviour }]) {
            expect(compareFingerprints({ ...committed, [id]: entry }, current, empty).stale).toEqual([message]);
        }
    });

    it('name a rule with checks or why but no fingerprint, and a fingerprint without content', () => {
        const { 'NET-SEC-001': _dropped, ...rest } = committed;
        expect(compareFingerprints({ ...rest, 'GHOST-001': { source: 'x', behaviour: 'x' } }, current, empty).problems).toEqual([
            'content for NET-SEC-001 has no fingerprint (bun scripts/site-data/fingerprints.ts --write)',
            'fingerprint for GHOST-001 has no rule with checks or why: remove it (bun scripts/site-data/fingerprints.ts --write)',
        ]);
    });

    /** A copy of the committed file in a temporary directory; removed after `run`. */
    const withCopy = <T>(entries: Record<string, unknown>, run: (file: string) => T): T => {
        const dir = mkdtempSync(join(tmpdir(), 'fingerprints-'));
        const file = join(dir, 'fingerprints.json');
        writeFileSync(file, `${JSON.stringify(entries, null, 2)}\n`);
        try {
            return run(file);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    };
    const readJson = (file: string): Record<string, Fingerprint> => JSON.parse(readFileSync(file, 'utf8')) as Record<string, Fingerprint>;

    it('--write leaves a stale entry and exits 1; --reread records it', () => {
        const { 'NET-SEC-001': _dropped, ...rest } = committed;
        const stale = { source: committed['NET-SVC-005']?.source, behaviour: 'old' };
        const moved = { source: 'old', behaviour: committed['NET-SVC-006']?.behaviour };
        const entries = { ...rest, 'NET-SVC-005': stale, 'NET-SVC-006': moved, 'GHOST-001': { source: 'x', behaviour: 'x' } };
        withCopy(entries, (file) => {
            expect(writeFingerprints(file, current, empty)).toEqual({ written: Object.keys(current).length, stale: [STALE('NET-SVC-005')], cleared: ['NET-SVC-006'] });
            const written = readJson(file);
            expect(Object.keys(written)).toEqual(Object.keys(current));
            expect(written['NET-SVC-005']).toEqual(stale as Fingerprint);
            expect(written['NET-SVC-006']).toEqual(current['NET-SVC-006'] as Fingerprint);
            expect(written['NET-SEC-001']).toEqual(current['NET-SEC-001'] as Fingerprint);
            expect(readFileSync(file, 'utf8').endsWith('}\n')).toBe(true);

            const lines: string[] = [];
            const env = { engine, content, file, evidence, out: (l: string) => lines.push(l), err: (l: string) => lines.push(l) };
            expect(cli(['--write'], env)).toBe(1);
            expect(lines).toContain(STALE('NET-SVC-005'));
            expect(cli([], env)).toBe(1);
            expect(cli(['--write', '--reread', 'NET-SVC-005'], env)).toBe(0);
            expect(readJson(file)).toEqual(current);
            expect(cli([], env)).toBe(0);
        });
    }, 60_000);

    it('--reread a rule with no fingerprint is refused and writes nothing', () => {
        withCopy(committed, (file) => {
            const before = readFileSync(file, 'utf8');
            expect(() => writeFingerprints(file, current, empty, ['GHOST-001'])).toThrow('GHOST-001');
            expect(readFileSync(file, 'utf8')).toBe(before);
        });
    });

    it('the check prints moved rules and exits 0', () => {
        const moved = { ...committed, 'NET-SVC-006': { source: 'old', behaviour: committed['NET-SVC-006']?.behaviour } };
        withCopy(moved, (file) => {
            const out: string[] = [];
            expect(cli([], { engine, content, file, evidence, out: (l) => out.push(l), err: (l) => out.push(l) })).toBe(0);
            const n = Object.keys(current).length;
            expect(out).toEqual([
                CLEARED_HEADING(1),
                '  NET-SVC-006: source moved, behaviour unchanged',
                `fingerprints: ${n - 1} rules match, 1 moved, cleared (record them with bun scripts/site-data/fingerprints.ts --write)`,
            ]);
        });
    }, 30_000);

    it('the check exits 1 on a missing or a surplus entry', () => {
        const { 'NET-SEC-001': _dropped, ...rest } = committed;
        for (const entries of [rest, { ...committed, 'GHOST-001': { source: 'x', behaviour: 'x' } }]) {
            withCopy(entries, (file) => {
                const err: string[] = [];
                expect(cli([], { engine, content, file, evidence, out: () => {}, err: (l) => err.push(l) })).toBe(1);
                expect(err).toHaveLength(1);
            });
        }
    }, 30_000);

    it('refuse --reread without --write, and --evidence with another flag', () => {
        const env = { engine, content, file: '/nonexistent', evidence, out: () => {}, err: () => {} };
        expect(() => cli(['--reread', 'NET-SVC-005'], env)).toThrow('--reread needs --write');
        expect(() => cli(['--evidence', '--write'], env)).toThrow('--evidence takes no other flag');
    });

    // The moved, cleared list. Replaying 0.16.0 (the code before it, af8f142,
    // against its own, c8e333c, on the same test configurations) clears 128
    // rules whose source moved. 0.16.0 corrected the pages of nine of them for
    // behaviour that no example or test configuration exercises, found by a
    // review of the release, not by their findings. These nine must be in the
    // list that review reads.
    const CORRECTED_IN_0_16_0 = ['AOSSW-MGMT-002', 'AOSSW-SEC-003', 'AOSSW-SEC-004', 'AOSSW-TIME-001', 'ARU-HTTP-001', 'ARU-NTP-002', 'ARU-SEC-003', 'CISCO-REF-002', 'HUAWEI-SYS-006'];

    it('list the rules that moved but cleared, on the check and on --write (0.16.0)', () => {
        for (const id of CORRECTED_IN_0_16_0) expect(empty).not.toContain(id);
        const before = { ...committed };
        for (const id of CORRECTED_IN_0_16_0) before[id] = { source: `${id} at af8f142`, behaviour: committed[id]?.behaviour as string };
        const listed = CORRECTED_IN_0_16_0.map((id) => `  ${id}: source moved, behaviour unchanged`);
        withCopy(before, (file) => {
            const out: string[] = [];
            const env = { engine, content, file, evidence, out: (l: string) => out.push(l), err: (l: string) => out.push(l) };
            expect(cli([], env)).toBe(0);
            expect(out.slice(0, 10)).toEqual([CLEARED_HEADING(9), ...listed]);
            out.length = 0;
            expect(cli(['--write'], env)).toBe(0);
            expect(out.slice(0, 10)).toEqual([CLEARED_HEADING(9), ...listed]);
            expect(readJson(file)).toEqual(current);
            expect(writeFingerprints(file, current, empty).cleared).toEqual([]);
        });
    }, 30_000);

    it('keep the moved, cleared list after a --write with --since the previous release', () => {
        const release = { ...committed };
        for (const id of CORRECTED_IN_0_16_0) release[id] = { source: `${id} at the release`, behaviour: committed[id]?.behaviour as string };
        const listed = CORRECTED_IN_0_16_0.map((id) => `  ${id}: source moved, behaviour unchanged`);
        const asked: string[] = [];
        const gitShow = (ref: string, path: string): string => {
            asked.push(`${ref}:${path}`);
            return `${JSON.stringify(release, null, 2)}\n`;
        };
        withCopy(release, (file) => {
            const out: string[] = [];
            const env = { engine, content, file, evidence, gitShow, out: (l: string) => out.push(l), err: (l: string) => out.push(l) };
            expect(cli(['--write'], env)).toBe(0);
            expect(out.slice(0, 10)).toEqual([CLEARED_HEADING(9), ...listed]);
            // After the --write, the check alone no longer lists them...
            out.length = 0;
            expect(cli([], env)).toBe(0);
            expect(out).toEqual([`fingerprints: ${Object.keys(current).length} rules match`]);
            // ...and --since the release still does, on the check and on --write.
            const heading = `moved, cleared since cli-v9.9.9: 9 rules whose source moved and whose findings did not; review them against the CHANGELOG`;
            out.length = 0;
            expect(cli(['--since', 'cli-v9.9.9'], env)).toBe(0);
            expect(out.slice(0, 10)).toEqual([heading, ...listed]);
            out.length = 0;
            expect(cli(['--write', '--since', 'cli-v9.9.9'], env)).toBe(0);
            expect(out.slice(0, 10)).toEqual([heading, ...listed]);
            expect(asked).toEqual([`cli-v9.9.9:${FINGERPRINTS_FILE}`, `cli-v9.9.9:${FINGERPRINTS_FILE}`]);
        });
    }, 60_000);

    it('--since reads the file at a git ref', () => {
        const run = Bun.spawnSync(['git', '-C', ROOT, 'show', `HEAD:${FINGERPRINTS_FILE}`]);
        expect(run.exitCode).toBe(0);
        const atHead = JSON.parse(run.stdout.toString()) as Record<string, Fingerprint>;
        const expected = compareFingerprints(atHead, current, empty).moved;
        const out: string[] = [];
        expect(cli(['--since', 'HEAD'], { engine, content, file: join(ROOT, FINGERPRINTS_FILE), evidence, out: (l) => out.push(l), err: () => {} })).toBeGreaterThanOrEqual(0);
        expect(out[0]).toBe(`moved, cleared since HEAD: ${expected.length} rules whose source moved and whose findings did not; review them against the CHANGELOG`);
        expect(out.slice(1, 1 + expected.length)).toEqual(expected.map((m) => `  ${m}`));
    }, 30_000);

    it('--since fails on a bad ref, a missing file, a file in the old format and a flag-like ref', () => {
        const env = { engine, content, file: join(ROOT, FINGERPRINTS_FILE), evidence, out: () => {}, err: () => {} };
        expect(() => cli(['--since', 'no-such-ref-for-fingerprints'], env)).toThrow(`--since no-such-ref-for-fingerprints: cannot read ${FINGERPRINTS_FILE} at that ref`);
        // Git's empty tree exists in every repository, shallow clones included, and holds no file.
        const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
        expect(() => cli(['--since', EMPTY_TREE], env)).toThrow(`--since ${EMPTY_TREE}: cannot read ${FINGERPRINTS_FILE} at that ref`);
        const old = (): string => JSON.stringify({ 'NET-SEC-001': 'bce2639455044581f24c5e89a6121618d9dd1efceab16d045a5aed5ee5f97cbb' });
        expect(() => cli(['--since', 'old'], { ...env, gitShow: old })).toThrow('are not {source, behaviour} fingerprints (it predates the format)');
        expect(() => cli(['--since', 'not-json'], { ...env, gitShow: () => 'not json' })).toThrow('at that ref is not JSON');
        expect(() => cli(['--since=--help'], { ...env, gitShow: old })).toThrow('--since needs a git ref');
        expect(() => cli(['--evidence', '--since', 'HEAD'], env)).toThrow('--evidence takes no other flag');
    }, 30_000);

    it('read a test configuration written as JSON or YAML; skip the manifests, dotfiles and notes', () => {
        const dir = mkdtempSync(join(tmpdir(), 'fingerprints-'));
        try {
            const put = (path: string, text: string): void => {
                mkdirSync(join(dir, path, '..'), { recursive: true });
                writeFileSync(join(dir, path), text);
            };
            put('packages/core/test/fixtures/cisco-ios/startup.json', '{"hostname": "r1"}\n');
            put('packages/core/test/fixtures/cumulus-nvue-yaml/startup.yaml', '- set:\n    system:\n      hostname: leaf1\n');
            put('packages/core/test/fixtures/cisco-ios/notes.yml', 'hostname: r1\n');
            put('packages/core/test/fixtures/sanitize/planted/planted.json', '{}\n');
            put('tests/fixtures/site/samples.yaml', '[]\n');
            put('packages/core/test/fixtures/cisco-ios/.gitkeep', '');
            put('packages/core/test/fixtures/cisco-ios/README.md', '# notes\n');
            expect(testConfigurations(dir, engine.core)).toEqual([
                { path: 'packages/core/test/fixtures/cisco-ios/notes.yml', vendor: 'cisco-ios' },
                { path: 'packages/core/test/fixtures/cisco-ios/startup.json', vendor: 'cisco-ios' },
                { path: 'packages/core/test/fixtures/cumulus-nvue-yaml/startup.yaml', vendor: 'cumulus-linux' },
            ]);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });

    it('keep a no-evidence rule whose source moved stale, on the check and on --write', () => {
        const id = 'GHOST-EMPTY-001';
        const rule: IRule = { ...ruleById('NET-SVC-005'), id, selector: 'no-such-command-anywhere' };
        const noEvidence: Evidence = { examples: () => [], configurations: () => [] };
        const fixtureContent: Content = { ...content, rules: new Map([[id, { sources: [], why: 'A fixture with no evidence.' }]]) };
        const entry = { source: 'old', behaviour: behaviourDigest(rule, noEvidence).digest };
        const message = `content for ${id} may be stale: its source moved and it has no finding to compare (no example, no finding on its vendor test configurations); re-read checks/why, then run bun scripts/site-data/fingerprints.ts --write --reread ${id}`;
        withCopy({ [id]: entry }, (file) => {
            const root = join(file, '..');
            const src = join(root, 'packages/rules-default/src');
            mkdirSync(src, { recursive: true });
            writeFileSync(join(src, 'fixture.ts'), `export const rule = { id: '${id}', selector: 'no-such-command-anywhere' };\n`);
            const fixtureEngine: Engine = { ...engine, root, rules: [rule], examples: {}, jsonRuleFiles: [] };
            const fixtureCurrent = computeFingerprints(fixtureEngine, fixtureContent, undefined, noEvidence);
            const fixtureEmpty = emptyEvidence(fixtureEngine, fixtureContent, noEvidence);
            expect(fixtureEmpty).toEqual([id]);
            const err: string[] = [];
            const env = { engine: fixtureEngine, content: fixtureContent, file, evidence: noEvidence, out: () => {}, err: (l: string) => err.push(l) };
            expect(cli([], env)).toBe(1);
            expect(err).toEqual([message]);
            err.length = 0;
            expect(cli(['--write'], env)).toBe(1);
            expect(err).toEqual([message]);
            expect(readJson(file)[id]).toEqual(entry);
            expect(writeFingerprints(file, fixtureCurrent, fixtureEmpty)).toEqual({ written: 1, stale: [message], cleared: [] });
            expect(readJson(file)[id]).toEqual(entry);
            expect(cli(['--write', '--reread', id], env)).toBe(0);
            expect(readJson(file)).toEqual(fixtureCurrent);
        });
    }, 30_000);

    it('names the rules whose evidence is empty', () => {
        const ghost: IRule = {
            id: 'GHOST-EMPTY-001',
            selector: 'no-such-command-anywhere',
            vendor: 'cisco-ios',
            metadata: { level: 'warning', obu: 'test', owner: 'test' },
            check: (node) => ({ passed: false, message: 'never', ruleId: 'GHOST-EMPTY-001', nodeId: node.id, level: 'warning' }),
        };
        const withGhost: Engine = { ...engine, rules: [...engine.rules, ghost] };
        const ghostEvidence = loadEvidence(withGhost);
        expect(ghostEvidence.examples(ghost)).toEqual([]);
        expect(behaviourDigest(ghost, ghostEvidence).empty).toBe(true);
        const rules = new Map(content.rules);
        rules.set(ghost.id, { sources: [], why: 'A page with nothing to compare.' });
        const out: string[] = [];
        expect(cli(['--evidence'], { engine: withGhost, content: { ...content, rules }, file: '/nonexistent', evidence: ghostEvidence, out: (l) => out.push(l), err: (l) => out.push(l) })).toBe(0);
        expect(out).toContain('GHOST-EMPTY-001: no example and no finding on its vendor test configurations');
        // A rule with a failing example is never empty.
        expect(behaviourDigest(ruleById('NET-SVC-005'), evidence).empty).toBe(false);
    });

    it('a rule with no example and only passing results has empty evidence; one failing result is evidence', () => {
        const rule = (id: string, passed: boolean): IRule => ({
            id,
            selector: 'interface',
            vendor: 'cisco-ios',
            metadata: { level: 'warning', obu: 'test', owner: 'test' },
            check: (node) => ({ passed, message: 'checked', ruleId: id, nodeId: node.id, level: passed ? 'info' : 'warning', loc: node.loc }),
        });
        const passing = rule('GHOST-PASS-001', true);
        const failing = rule('GHOST-FAIL-001', false);
        const ghostEvidence = loadEvidence({ ...engine, rules: [...engine.rules, passing, failing] });
        expect(ghostEvidence.configurations(passing).some((c) => c.results.length > 0)).toBe(true);
        expect(behaviourDigest(passing, ghostEvidence).empty).toBe(true);
        expect(behaviourDigest(failing, ghostEvidence).empty).toBe(false);
    });

    it('a rule with empty evidence whose source moved is stale, not moved', () => {
        const id = empty[0] ?? 'NET-SVC-005';
        const moved = { ...committed, [id]: { source: 'old', behaviour: committed[id]?.behaviour } };
        expect(compareFingerprints(moved, current, [id]).stale).toEqual([
            `content for ${id} may be stale: its source moved and it has no finding to compare (no example, no finding on its vendor test configurations); re-read checks/why, then run bun scripts/site-data/fingerprints.ts --write --reread ${id}`,
        ]);
        expect(compareFingerprints(moved, current, [id]).moved).toEqual([]);
    });
});
