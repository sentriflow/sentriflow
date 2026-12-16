/**
 * Site data rule records: `buildRules` joins the engine's rules,
 * the content files, the corpus summary and the release history.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import type { IRule } from '@sentriflow/core';
import { loadContent } from '../../scripts/site-data/content';
import type { Content } from '../../scripts/site-data/content';
import { ruleHistory } from '../../scripts/site-data/history';
import type { RuleHistory } from '../../scripts/site-data/history';
import { loadEngine, SiteDataError } from '../../scripts/site-data/engine';
import { buildRules } from '../../scripts/site-data/rules';
import { buildFrameworks, FRAMEWORK_PAGE_MIN_RULES } from '../../scripts/site-data/framework-data';
import { loadFrameworks, type Framework } from '../../scripts/site-data/frameworks';
import type { Engine, SiteRule } from '../../scripts/site-data/types';
import type { CorpusSummary } from '../../scripts/corpus/summary';

const ROOT = resolve(import.meta.dir, '../..');
const RELEASE_DATE = '2026-12-03';

let engine: Engine;
let content: Content;
let corpus: CorpusSummary;
let rules: SiteRule[];
let byId: Map<string, SiteRule>;

const emptyHistory: RuleHistory = { firstRelease: new Map(), released: new Set() };

beforeAll(async () => {
    engine = await loadEngine(ROOT);
    content = loadContent(join(ROOT, 'packages/rules-default/content'));
    corpus = JSON.parse(readFileSync(join(ROOT, 'docs/corpus-summary.json'), 'utf8')) as CorpusSummary;
    rules = buildRules(engine, content, corpus, ruleHistory(ROOT), RELEASE_DATE);
    byId = new Map(rules.map((r) => [r.id, r]));
});

function rule(id: string): SiteRule {
    const r = byId.get(id);
    if (!r) throw new Error(`no site rule ${id}`);
    return r;
}

describe('loadEngine', () => {
    it('yields the same ids as allRules', () => {
        expect(engine.rules.map((r) => r.id)).toEqual(allRules.map((r) => r.id));
    });

    it('reads the version from the cli package', () => {
        const pkg = JSON.parse(readFileSync(join(ROOT, 'packages/cli/package.json'), 'utf8')) as { version: string };
        expect(engine.version).toBe(pkg.version);
    });

    it('throws SiteDataError naming the missing file', async () => {
        const err = await loadEngine(join(ROOT, 'does-not-exist')).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(SiteDataError);
        expect((err as Error).message).toContain('packages/core/src/index.ts');
    });
});

describe('buildRules on the real data', () => {
    it('has one record per engine rule', () => {
        expect(rules.length).toBe(allRules.length);
    });

    it('CISCO-SEC-001', () => {
        const r = rule('CISCO-SEC-001');
        expect(r.level).toBe('error');
        expect(r.levels).toEqual(['error', 'warning']);
        expect(r.vendors).toEqual(['cisco-ios']);
        expect(r.category).toBe('Authentication');
        expect(r.cwe).toEqual(['CWE-256', 'CWE-261']);
        const findings = r.examples?.fail.findings ?? [];
        expect(findings.length).toBe(3);
        expect(r.masksSecrets).toBe(true);
        for (const f of findings) {
            expect(f.message).not.toContain('cisco123');
            expect(f.message).not.toContain('bgpplain');
        }
    });

    it('NET-DOC-001 applies to every platform', () => {
        expect(rule('NET-DOC-001').vendors).toEqual(content.vendors.map((v) => v.id));
        expect(rule('NET-DOC-001').vendors.length).toBe(16);
    });

    it('JSON-CISCO-001 messages are the JSON failureMessage', () => {
        const file = JSON.parse(readFileSync(join(ROOT, 'packages/rules-default/src/json/cisco-json-rules.json'), 'utf8')) as {
            rules: { id: string; failureMessage?: string }[];
        };
        const expected = file.rules.find((r) => r.id === 'JSON-CISCO-001')?.failureMessage;
        expect(expected).toBeDefined();
        expect(rule('JSON-CISCO-001').messages).toEqual([expected as string]);
    });

    it('points every rule at the line of its id', () => {
        for (const r of rules) {
            expect(r.source.path.startsWith('packages/rules-default/src/')).toBe(true);
            const line = readFileSync(join(ROOT, r.source.path), 'utf8').split(/\r?\n/)[r.source.line - 1];
            expect(line ?? '').toContain(r.id);
        }
    });

    it('records the example\'s own site vendor on every example', () => {
        const ids = new Set(content.vendors.map((v) => v.id));
        for (const r of rules.filter((x) => x.examples)) {
            expect(ids.has(r.examples?.vendor ?? '')).toBe(true);
        }
        expect(rule('CISCO-SEC-001').examples?.vendor).toBe('cisco-ios');
    });

    it('writes every example for one of its own rule\'s platforms (review Minor 2)', () => {
        const off = rules.filter((x) => x.examples && !x.vendors.includes(x.examples.vendor)).map((x) => `${x.id}: ${x.examples?.vendor}`);
        expect(off).toEqual([]);
        expect(rule('CISCO-SEC-002').examples?.vendor).toBe('cisco-nxos');
    });

    it('is indexable only when title, why and examples are all present', () => {
        for (const r of rules) {
            expect(r.indexable).toBe(r.completeness.title && r.completeness.why && r.completeness.examples);
        }
    });

    it('keeps prevalence as in the summary', () => {
        for (const r of rules) {
            expect(r.prevalence).toEqual(corpus.rules[r.id] ?? {});
        }
    });

    it('keeps same-category lists short, shared-vendor and without the rule itself', () => {
        for (const r of rules) {
            expect(r.sameCategory.length).toBeLessThanOrEqual(6);
            expect(r.sameCategory).not.toContain(r.id);
            expect(r.sameCheck).not.toContain(r.id);
            for (const other of r.sameCategory) {
                const o = rule(other);
                expect(o.category).toBe(r.category);
                expect(o.vendors.some((v) => r.vendors.includes(v))).toBe(true);
            }
        }
    });

    it('numbers finding lines from 1, as the CLI prints them', () => {
        expect(rule('CISCO-SEC-001').examples?.fail.findings.map((f) => f.line)).toEqual([1, 2, 4]);
        expect(rule('NET-MGMT-001').examples?.fail.findings.map((f) => f.line)).toEqual([2]);
        for (const r of rules) {
            const count = (r.examples?.fail.text ?? '').split('\n').length;
            for (const f of r.examples?.fail.findings ?? []) {
                expect(f.line).toBeGreaterThanOrEqual(0);
                expect(f.line).toBeLessThanOrEqual(count);
            }
        }
    });

    // Same check on other platforms: the other rule shares the topic and reaches
    // at least one platform this rule does not (a vendor outside this rule's list).
    it('lists as the same check exactly the same-topic rules that reach another platform', () => {
        let nonEmpty = 0;
        for (const r of rules) {
            const expected = rules
                .filter((o) => o.id !== r.id && r.topic !== undefined && o.topic === r.topic)
                .filter((o) => o.vendors.some((v) => !r.vendors.includes(v)))
                .map((o) => o.id)
                .sort();
            expect({ id: r.id, sameCheck: [...r.sameCheck].sort() }).toEqual({ id: r.id, sameCheck: expected });
            if (r.sameCheck.length > 0) nonEmpty++;
        }
        expect(nonEmpty).toBeGreaterThan(0);
    });

    it('never lists a same-platform rule as the same check on another platform', () => {
        // NET-SEC-001 and NET-AAA-003 share the plaintext-passwords topic on Cisco IOS.
        const sec = rule('NET-SEC-001');
        expect(sec.topic).toBe(rule('NET-AAA-003').topic);
        expect(sec.sameCheck).not.toContain('NET-AAA-003');
    });

    it('dates every rule', () => {
        for (const r of rules) expect(r.lastModified).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    });

    it('dates content from the content repo it is given, not the engine root', () => {
        const id = [...content.rules.keys()].find((k) => engine.rules.some((r) => r.id === k));
        if (id === undefined) throw new Error('no rule with a content file');
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === id) };
        const [fromGit] = buildRules(eng, content, corpus, emptyHistory, '1999-01-01');
        expect(fromGit?.lastModified).not.toBe('1999-01-01');
        const noGit = mkdtempSync(join(tmpdir(), 'content-repo-'));
        try {
            const [fromNone] = buildRules(eng, content, corpus, emptyHistory, '1999-01-01', noGit);
            expect(fromNone?.lastModified).toBe('1999-01-01');
        } finally {
            rmSync(noGit, { recursive: true, force: true });
        }
    });
});

describe('buildRules with a fake engine', () => {
    // The id must be declared in the tree (source lookup), so the fake borrows a real one.
    const fake: IRule = {
        id: 'NET-DOC-001',
        vendor: 'cisco-ios',
        category: 'Fake',
        selector: 'interface',
        metadata: { level: 'warning', obu: 'x', owner: 'x', description: 'fake rule' },
        check: (node) => ({ passed: false, message: 'always fails', ruleId: 'NET-DOC-001', nodeId: node.id, level: 'warning' }),
    };
    const emptyContent = (rules: Content['rules']): Content => ({ rules, vendors: content.vendors, removed: [] });

    it('gives a finding without a location line 0', () => {
        const eng: Engine = {
            ...engine,
            rules: [fake],
            examples: { 'NET-DOC-001': { vendor: 'cisco', fail: 'interface Gi0/1\n', pass: 'interface Gi0/2\n' } },
        };
        const [built] = buildRules(eng, emptyContent(new Map()), corpus, emptyHistory, RELEASE_DATE);
        expect(built?.examples?.fail.findings).toEqual([{ line: 0, level: 'warning', message: 'always fails' }]);
        expect(built?.levels).toEqual(['warning']);
    });

    it('throws when the example is written for a platform the rule does not cover', () => {
        const eng: Engine = {
            ...engine,
            rules: [fake],
            examples: { 'NET-DOC-001': { vendor: 'junos', fail: 'interfaces { ge-0/0/0; }\n', pass: 'interfaces { ge-0/0/1; }\n' } },
        };
        expect(() => buildRules(eng, emptyContent(new Map()), corpus, emptyHistory, RELEASE_DATE)).toThrow(/NET-DOC-001.*juniper-junos.*not one of the rule's platforms/);
    });

    it('drops why when the content has no checked record', () => {
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === 'NET-DOC-001') };
        const c = emptyContent(new Map([['NET-DOC-001', { title: 'T', why: 'Because.', sources: [{ title: 's', url: 'https://example.com' }] }]]));
        const [built] = buildRules(eng, c, corpus, emptyHistory, RELEASE_DATE);
        expect(built?.why).toBeUndefined();
        expect(built?.completeness.why).toBe(false);
        expect(built?.completeness.title).toBe(true);
    });

    it('keeps why and the checked source when checked is present', () => {
        const src = { title: 's', url: 'https://example.com' };
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === 'NET-DOC-001') };
        const c = emptyContent(new Map([['NET-DOC-001', { why: 'Because.', sources: [src], checked: { against: src.url, date: '2026-12-01' } }]]));
        const [built] = buildRules(eng, c, corpus, emptyHistory, RELEASE_DATE);
        expect(built?.why).toBe('Because.');
        expect(built?.checked).toEqual({ against: src, date: '2026-12-01' });
    });

    it('carries the content knownIssue onto the record, and leaves it out otherwise', () => {
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === 'NET-DOC-001') };
        const c = emptyContent(new Map([['NET-DOC-001', { knownIssue: 'Never fires.', sources: [] }]]));
        expect(buildRules(eng, c, corpus, emptyHistory, RELEASE_DATE)[0]?.knownIssue).toBe('Never fires.');
        expect(buildRules(eng, emptyContent(new Map()), corpus, emptyHistory, RELEASE_DATE)[0]).not.toHaveProperty('knownIssue');
    });

    it('dates a rule by the later of its content date and the release date (review Minor 6)', () => {
        const id = [...content.rules.keys()].find((k) => engine.rules.some((r) => r.id === k));
        if (id === undefined) throw new Error('no rule with a content file');
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === id) };
        const [later] = buildRules(eng, content, corpus, emptyHistory, '2999-01-01');
        expect(later?.lastModified).toBe('2999-01-01');
        const [earlier] = buildRules(eng, content, corpus, emptyHistory, '1999-01-01');
        expect(earlier?.lastModified).not.toBe('1999-01-01');
    });

    it('ignores content for an id the engine does not have', () => {
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === 'NET-DOC-001') };
        const c = emptyContent(new Map([['GHOST-001', { title: 'Ghost', sources: [] }]]));
        const built = buildRules(eng, c, corpus, emptyHistory, RELEASE_DATE);
        expect(built.map((r) => r.id)).toEqual(['NET-DOC-001']);
    });

    it('uses the release date and history when there is no content file', () => {
        const eng = { ...engine, rules: engine.rules.filter((r) => r.id === 'NET-DOC-001') };
        const h: RuleHistory = { firstRelease: new Map([['NET-DOC-001', '0.1.0']]), released: new Set(['NET-DOC-001']) };
        // A directory with no git history, so the repository's own commit dates for the
        // rule's content file cannot leak in: only the release date remains.
        const noHistory = mkdtempSync(join(tmpdir(), 'sf-no-history-'));
        try {
            const [built] = buildRules(eng, emptyContent(new Map()), corpus, h, RELEASE_DATE, noHistory);
            expect(built?.since).toBe('0.1.0');
            expect(built?.lastModified).toBe(RELEASE_DATE);
        } finally {
            rmSync(noHistory, { recursive: true, force: true });
        }
    });
});

/**
 * A fictitious benchmark-shaped framework for the benchmark paths of buildFrameworks
 * (the `cis` slug's shape): a fixture, not a mapping file, implying no published mapping.
 */
const BENCH_FIXTURE_URL = 'https://example.org/example-benchmark-l1';
const BENCH_FIXTURE: Framework = {
    slug: 'cis',
    name: 'Example Benchmarks',
    benchmarks: [
        {
            id: 'example-bench',
            name: 'Example Benchmark',
            version: 'v1.0.0',
            listings: [{ level: 1, title: 'Example Benchmark v1.0.0 L1', url: BENCH_FIXTURE_URL }],
            vendors: ['cisco-ios'],
        },
    ],
    controls: [
        {
            id: '1.1.1',
            title: 'Example recommendation',
            benchmark: 'example-bench',
            rules: [{ id: 'NET-AAA-003', note: 'Fixture note.', checked: { against: BENCH_FIXTURE_URL, date: '2026-12-05' } }],
        },
    ],
};

/** A fictitious framework under a slug that is not in REVIEWED_FRAMEWORKS, with the rules of `like` (at least five). */
function exampleFramework(like: Framework): Framework {
    const url = 'https://example.org/example-framework';
    const rules = like.controls.flatMap((c) => c.rules).map((m) => ({ ...m, note: 'Fixture note.', checked: { against: url, date: '2026-12-05' } }));
    return { slug: 'example-framework', name: 'Example Framework', version: '1.0', source: { title: 'Example Framework 1.0', url }, controls: [{ id: 'EX-1.1', title: 'Example control', rules }] };
}

describe('related controls in site data (buildFrameworks)', () => {
    let loaded: Framework[];
    beforeAll(() => {
        loaded = loadFrameworks(join(ROOT, 'packages/rules-default/content/frameworks'), new Set(allRules.map((r) => r.id)), new Set(content.vendors.map((v) => v.id)));
    });
    /** Fresh copies: buildFrameworks fills `frameworks` on the records it is given. */
    const fresh = (): SiteRule[] => structuredClone(rules);
    const nistRuleIds = (): string[] => [...new Set(loaded.find((f) => f.slug === 'nist-csf')?.controls.flatMap((c) => c.rules.map((m) => m.id)) ?? [])];

    it('gives a rule mapped in nist-csf.yaml a FrameworkRef with the framework name, version and control id', () => {
        const recs = fresh();
        buildFrameworks(loaded, recs, false);
        const r = recs.find((x) => x.id === 'NET-MGMT-001');
        expect(r?.frameworks).toContainEqual(
            expect.objectContaining({
                framework: 'nist-csf',
                frameworkName: 'NIST Cybersecurity Framework',
                version: '2.0',
                controlId: 'PR.DS-02',
                checkedAgainst: { title: 'NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0', url: 'https://doi.org/10.6028/NIST.CSWP.29' },
            }),
        );
    });

    it('gives a rule mapped in pci-dss.yaml a FrameworkRef with the framework name, version and requirement number', () => {
        const recs = fresh();
        buildFrameworks(loaded, recs, false);
        const r = recs.find((x) => x.id === 'FGT-HARD-006');
        expect(r?.frameworks).toContainEqual(
            expect.objectContaining({
                framework: 'pci-dss',
                frameworkName: 'PCI DSS',
                version: 'v4.0.1',
                controlId: '8.3.2',
                checkedAgainst: { title: 'PCI DSS v4.0.1 (June 2024), PCI SSC Document Library', url: 'https://www.pcisecuritystandards.org/document_library/' },
            }),
        );
    });

    it('leaves a rule with no mapping an empty list', () => {
        const recs = fresh();
        buildFrameworks(loaded, recs, true);
        const mapped = new Set(loaded.flatMap((f) => f.controls.flatMap((c) => c.rules.map((m) => m.id))));
        const unmapped = recs.find((x) => !mapped.has(x.id));
        expect(unmapped?.frameworks).toEqual([]);
    });

    it('lists the frameworks in page order with controls and the number of related rules', () => {
        const site = buildFrameworks(loaded, fresh(), false);
        expect(site.map((f) => f.slug)).toEqual(['nist-csf', 'pci-dss', 'cis']);
        for (const f of site) {
            const ids = new Set(f.controls.flatMap((c) => c.rules.map((m) => m.id)));
            expect({ slug: f.slug, ruleCount: f.ruleCount }).toEqual({ slug: f.slug, ruleCount: ids.size });
            for (const c of f.controls) for (const m of c.rules) expect(m.checked.against.url).toMatch(/^https:\/\//);
        }
        const nist = site.find((f) => f.slug === 'nist-csf');
        expect(nist?.version).toBe('2.0');
        expect(nist?.benchmarks).toBeUndefined();
        const pci = site.find((f) => f.slug === 'pci-dss');
        expect({ version: pci?.version, ruleCount: pci?.ruleCount, controls: pci?.controls.length }).toEqual({ version: 'v4.0.1', ruleCount: 40, controls: 12 });
        expect(pci?.benchmarks).toBeUndefined();
    });

    it('gives a benchmark-shaped framework its benchmarks and listings (fixture framework)', () => {
        const site = buildFrameworks([BENCH_FIXTURE], fresh(), false);
        expect(site.map((f) => f.slug)).toEqual(['cis']);
        expect(site[0]?.benchmarks).toEqual([{ id: 'example-bench', name: 'Example Benchmark', version: 'v1.0.0', listings: [{ level: 1, title: 'Example Benchmark v1.0.0 L1', url: BENCH_FIXTURE_URL }], vendors: ['cisco-ios'] }]);
        expect(site[0]?.controls[0]).toEqual({ id: '1.1.1', title: 'Example recommendation', benchmark: 'example-bench', rules: [{ id: 'NET-AAA-003', note: 'Fixture note.', checked: { against: { title: 'Example Benchmark v1.0.0 L1', url: BENCH_FIXTURE_URL }, date: '2026-12-05' } }] });
    });

    it('publishes only frameworks in REVIEWED_FRAMEWORKS: a fixture framework with enough rules stays unpublished with the flag on', () => {
        const nist = loaded.find((f) => f.slug === 'nist-csf');
        if (!nist) throw new Error('no nist-csf in the repository');
        const example = exampleFramework(nist);
        const site = buildFrameworks([...loaded, example], fresh(), true);
        const got = site.map((f) => ({ slug: f.slug, ruleCount: f.ruleCount >= 5, published: f.published }));
        expect(got).toEqual([
            { slug: 'nist-csf', ruleCount: true, published: true },
            { slug: 'pci-dss', ruleCount: true, published: true },
            { slug: 'cis', ruleCount: true, published: true },
            { slug: 'example-framework', ruleCount: true, published: false },
        ]);
        // Listed, it is published like any other; the flag still has to be on.
        expect(buildFrameworks([example], fresh(), true, ['example-framework']).map((f) => f.published)).toEqual([true]);
        expect(buildFrameworks([example], fresh(), false, ['example-framework']).map((f) => f.published)).toEqual([false]);
        // Each real framework is published only while it is on the list.
        expect(buildFrameworks(loaded, fresh(), true, []).map((f) => f.published)).toEqual([false, false, false]);
        expect(buildFrameworks(loaded, fresh(), true, ['nist-csf']).map((f) => f.published)).toEqual([true, false, false]);
        expect(buildFrameworks(loaded, fresh(), true, ['pci-dss']).map((f) => f.published)).toEqual([false, true, false]);
        expect(buildFrameworks(loaded, fresh(), true, ['cis']).map((f) => f.published)).toEqual([false, false, true]);
    });

    it('publishes a framework only with the flag on and at least FRAMEWORK_PAGE_MIN_RULES related rules (preflight A7)', () => {
        expect(FRAMEWORK_PAGE_MIN_RULES).toBe(5);
        expect(buildFrameworks(loaded, fresh(), false).map((f) => f.published)).toEqual([false, false, false]);
        expect(buildFrameworks(loaded, fresh(), true).map((f) => f.published)).toEqual([true, true, true]);
        // Four NIST rules left in the engine: no page for NIST CSF; five: a page.
        const nist = nistRuleIds();
        const keep = (n: number): SiteRule[] => fresh().filter((x) => !nist.includes(x.id) || nist.slice(0, n).includes(x.id));
        const four = buildFrameworks(loaded, keep(4), true).find((f) => f.slug === 'nist-csf');
        expect({ ruleCount: four?.ruleCount, published: four?.published }).toEqual({ ruleCount: 4, published: false });
        const five = buildFrameworks(loaded, keep(5), true).find((f) => f.slug === 'nist-csf');
        expect({ ruleCount: five?.ruleCount, published: five?.published }).toEqual({ ruleCount: 5, published: true });
    });

    it('drops mappings to rules the engine root does not have (preflight A5)', () => {
        const gone = 'NET-MGMT-001';
        const recs = fresh().filter((x) => x.id !== gone);
        const site = buildFrameworks(loaded, recs, true);
        expect(site.flatMap((f) => f.controls.flatMap((c) => c.rules.map((m) => m.id)))).not.toContain(gone);
        for (const f of site) for (const c of f.controls) expect(c.rules.length).toBeGreaterThan(0);
        const all = buildFrameworks(loaded, fresh(), true);
        expect(site.find((f) => f.slug === 'nist-csf')?.ruleCount).toBe((all.find((f) => f.slug === 'nist-csf')?.ruleCount ?? 0) - 1);
    });

    it('fails when a benchmark mapping names a rule that runs on none of the benchmark vendors (preflight E4; fixture framework)', () => {
        const id = BENCH_FIXTURE.controls[0]?.rules[0]?.id;
        if (id === undefined) throw new Error('no mapping in the benchmark fixture');
        const frameworks = [...loaded.filter((f) => f.slug !== BENCH_FIXTURE.slug), BENCH_FIXTURE];
        expect(() => buildFrameworks(frameworks, fresh(), false)).not.toThrow();
        const recs = fresh();
        const target = recs.find((x) => x.id === id);
        if (!target) throw new Error(`no site rule ${id}`);
        target.vendors = ['no-such-vendor'];
        expect(() => buildFrameworks(frameworks, recs, false)).toThrow(SiteDataError);
        expect(() => buildFrameworks(frameworks, recs, false)).toThrow(new RegExp(`rule ${id} applies to none of the benchmark's vendors`));
    });
});
