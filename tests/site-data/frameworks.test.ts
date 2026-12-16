/**
 * Framework mapping files (decision 0022): `content/frameworks/<slug>.yaml` are read by
 * `scripts/site-data/frameworks.ts`, which accepts only checked, control-level mappings
 * to this repository's rules and names the file and entry in every problem.
 */
import { describe, it, expect } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import {
    CSF2_IDS,
    DRAFT_DATE,
    FrameworkError,
    benchmarkVendorProblems,
    checkDraft,
    filterToRules,
    frameworkRefsByRule,
    loadFrameworks,
    stripDraft,
    unreviewedMessage,
    type Framework,
} from '../../scripts/site-data/frameworks';
import { REVIEWED_FRAMEWORKS } from '../../packages/site/src/lib/flags.mjs';

const CONTENT_DIR = 'packages/rules-default/content';
const FRAMEWORKS_DIR = join(CONTENT_DIR, 'frameworks');
const RULE_IDS: ReadonlySet<string> = new Set(allRules.map((r) => r.id));

const NIST_URL = 'https://doi.org/10.6028/NIST.CSWP.29';
const PCI_URL = 'https://www.pcisecuritystandards.org/document_library/';
const REQ_URL = 'https://example.org/example-requirements';
const BENCH_A_L1 = 'https://example.org/example-benchmark-a-l1';
const BENCH_A_L2 = 'https://example.org/example-benchmark-a-l2';
const BENCH_B_L1 = 'https://example.org/example-benchmark-b-l1';

const NIST_HEAD = `framework: nist-csf
name: NIST Cybersecurity Framework
version: "2.0"
source: { title: "NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0", url: "${NIST_URL}" }
`;
// Fixture frameworks for the pci-dss and cis slugs' file formats (SPECS in frameworks.ts).
// Names, titles, versions and sources are fictitious; no published mapping is implied.
const REQ_HEAD = `framework: pci-dss
name: Example Requirements
version: "v9.9.9"
source: { title: "Example Requirements v9.9.9, example.org", url: "${REQ_URL}" }
`;
const BENCH_HEAD = `framework: cis
name: Example Benchmarks
benchmarks:
  - id: example-bench-a
    name: "Example Benchmark A"
    version: "v1.0.0"
    listings:
      - { level: 1, title: "Example Benchmark A v1.0.0 L1", url: "${BENCH_A_L1}" }
      - { level: 2, title: "Example Benchmark A v1.0.0 L2", url: "${BENCH_A_L2}" }
    vendors: [cisco-ios]
  - id: example-bench-b
    name: "Example Benchmark B"
    version: "v2.0.0"
    listings: [{ level: 1, title: "Example Benchmark B v2.0.0 L1", url: "${BENCH_B_L1}" }]
    vendors: [cisco-nxos, arista-eos]
`;

/** A rule entry, indented for a control's `rules` list. */
function rule(id: string, against: string, note = 'Checks that SSH is the only remote login transport.', date = '2026-12-05'): string {
    return `      - id: ${id}
        note: "${note}"
        checked: { against: "${against}", date: "${date}" }
`;
}

function control(id: string, title: string, rules: string, benchmark?: string): string {
    return `  - id: "${id}"
${benchmark === undefined ? '' : `    benchmark: ${benchmark}\n`}    title: "${title}"
    rules:
${rules}`;
}

const nist = (controls: string): string => `${NIST_HEAD}controls:\n${controls}`;
const req = (controls: string): string => `${REQ_HEAD}controls:\n${controls}`;
const bench = (controls: string): string => `${BENCH_HEAD}controls:\n${controls}`;

const NIST_OK = control('PR.AA-05', 'Access permissions are managed', rule('NET-MGMT-001', NIST_URL));
const REQ_OK = control('9.9.9', 'Example requirement label', rule('NET-MGMT-001', REQ_URL));
const BENCH_OK = control('1.1.1', 'Example recommendation', rule('NET-AAA-003', BENCH_A_L1), 'example-bench-a');

/** Content dir with the real vendors.yaml and the given framework files; runs `fn` on its frameworks dir. */
function withFiles<T>(files: Record<string, string>, fn: (dir: string) => T): T {
    const root = mkdtempSync(join(tmpdir(), 'frameworks-'));
    try {
        const dir = join(root, 'frameworks');
        mkdirSync(dir);
        copyFileSync(join(CONTENT_DIR, 'vendors.yaml'), join(root, 'vendors.yaml'));
        for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
        return fn(dir);
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
}

/** Every slug the loader knows: the format tests below load fixture files of each, so none is held back by the review gate. */
const ALL_SLUGS = ['nist-csf', 'pci-dss', 'cis'];

const load = (files: Record<string, string>): Framework[] => withFiles(files, (dir) => loadFrameworks(dir, RULE_IDS, undefined, ALL_SLUGS));

function problemsFor(files: Record<string, string>, reviewed: readonly string[] = ALL_SLUGS): string[] {
    return withFiles(files, (dir) => {
        try {
            loadFrameworks(dir, RULE_IDS, undefined, reviewed);
        } catch (e) {
            expect(e).toBeInstanceOf(FrameworkError);
            return (e as FrameworkError).problems;
        }
        return [];
    });
}

/** Exactly one problem; it names `file` and every string in `parts`. */
function expectOne(problems: string[], file: string, ...parts: string[]): void {
    expect(problems).toHaveLength(1);
    const p = problems[0] ?? '';
    expect(p).toStartWith(`frameworks/${file}: `);
    for (const part of parts) expect(p).toContain(part);
}

describe('mapping files in the repository', () => {
    const frameworks = loadFrameworks(FRAMEWORKS_DIR, RULE_IDS);

    it('loads the frameworks whose mappings passed independent review', () => {
        expect(readdirSync(FRAMEWORKS_DIR).sort()).toEqual(['cis.yaml', 'nist-csf.yaml', 'pci-dss.yaml']);
        expect(frameworks.map((f) => f.slug)).toEqual(ALL_SLUGS);
    });

    it('list each control\'s rules in built-in rule order, the order the extension writes disabled rules in', () => {
        const position = new Map(allRules.map((r, i) => [r.id, i]));
        for (const f of frameworks) {
            for (const c of f.controls) {
                const ids = c.rules.map((m) => m.id);
                const ordered = [...ids].sort((a, b) => (position.get(a) ?? 0) - (position.get(b) ?? 0));
                expect({ control: `${f.slug} ${c.benchmark ?? ''} ${c.id}`, ids }).toEqual({ control: `${f.slug} ${c.benchmark ?? ''} ${c.id}`, ids: ordered });
            }
        }
    });

    it('hold the name, display version and source the pages print', () => {
        const [n, p, cis] = frameworks;
        expect(n).toMatchObject({ name: 'NIST Cybersecurity Framework', version: '2.0', source: { title: 'NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0', url: NIST_URL } });
        expect(n?.benchmarks).toBeUndefined();
        expect(p).toMatchObject({ name: 'PCI DSS', version: 'v4.0.1', source: { title: 'PCI DSS v4.0.1 (June 2024), PCI SSC Document Library', url: PCI_URL } });
        expect(p?.benchmarks).toBeUndefined();
        expect(cis?.name).toBe('CIS Benchmarks');
        expect(cis?.version).toBeUndefined();
        expect(cis?.source).toBeUndefined();
        // "<name> <version>" is the page heading form.
        expect(`${n?.name} ${n?.version}`).toBe('NIST Cybersecurity Framework 2.0');
        expect(`${p?.name} ${p?.version}`).toBe('PCI DSS v4.0.1');
    });

    it('say in their header who owns control numbers and titles', () => {
        const head = (slug: string): string => readFileSync(join(FRAMEWORKS_DIR, `${slug}.yaml`), 'utf8');
        expect(head('nist-csf')).toContain('belong to their owner, NIST');
        expect(head('pci-dss')).toContain('belong to their owner, the PCI Security Standards Council');
        // PCI DSS titles are SentriFlow's own labels, not text of the standard.
        expect(head('pci-dss')).toContain("SentriFlow's own short labels of each requirement, not quotes");
        expect(head('cis')).toContain('belong to their owner, the Center for Internet Security');
        for (const slug of ALL_SLUGS) {
            expect(head(slug)).not.toMatch(/public domain|not licensed/i);
        }
    });

    it('PCI DSS v4.0.1: 40 related rules, each under one of 12 requirements', () => {
        const pci = frameworks.find((f) => f.slug === 'pci-dss');
        const pairs = pci?.controls.flatMap((c) => c.rules.map((m) => `${m.id} / ${c.id}`)) ?? [];
        expect(pci?.controls.map((c) => c.id)).toEqual(['1.2.5', '2.2.2', '2.2.4', '2.2.7', '8.2.8', '8.3.2', '8.3.6', '10.2.1', '10.2.1.2', '10.3.3', '10.6.1', '10.6.2']);
        expect(pairs).toHaveLength(40);
        expect(new Set(pci?.controls.flatMap((c) => c.rules.map((m) => m.id)))).toHaveProperty('size', 40);
        // FortiGate hardening (2026-12-15). FGT-POL-005 was left out of 1.2.5 until the rule
        // opened service groups and reported security policies with no service.
        expect(pairs).toContain('FGT-MGMT-004 / 8.3.6');
        expect(pairs).toContain('FGT-AUTH-001 / 8.3.2');
        expect(pairs).toContain('FGT-POL-005 / 1.2.5');
        // Left out: Telnet passes behind the Junos `protect:` prefix.
        expect(pairs).not.toContain('JSON-JUNOS-002 / 2.2.7');
        expect(pci?.controls.find((c) => c.id === '2.2.7')?.rules).toHaveLength(14);
        // The FortiGate maintainer-account note states the release that removed the account.
        const fgt = pci?.controls.find((c) => c.id === '2.2.2')?.rules.find((m) => m.id === 'FGT-HARD-004');
        expect(fgt?.note).toContain('FortiOS 7.2.4 removed the account');
    });

    it('CIS Benchmarks: 58 mappings to 32 rules across eight benchmarks', () => {
        const cis = frameworks.find((f) => f.slug === 'cis');
        const rules = cis?.controls.flatMap((c) => c.rules.map((m) => m.id)) ?? [];
        expect(rules).toHaveLength(58);
        expect(new Set(rules).size).toBe(32);
        expect(cis?.benchmarks).toHaveLength(8);
        expect(new Set(cis?.benchmarks?.flatMap((b) => b.vendors))).toEqual(
            new Set(['cisco-ios', 'cisco-nxos', 'paloalto-panos', 'fortinet-fortigate', 'arista-eos', 'juniper-junos']),
        );
    });

    it('load in page order, and a framework without a file is not an error (fixture files)', () => {
        const benchFile = bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b'));
        const files = { 'cis.yaml': benchFile, 'nist-csf.yaml': nist(NIST_OK), 'pci-dss.yaml': req(REQ_OK) };
        expect(load(files).map((f) => f.slug)).toEqual(['nist-csf', 'pci-dss', 'cis']);
        expect(load({ 'cis.yaml': benchFile }).map((f) => f.slug)).toEqual(['cis']);
        expect(load({}).map((f) => f.slug)).toEqual([]);
    });

    it('a content dir without frameworks/ has no frameworks', () => {
        expect(loadFrameworks(join(CONTENT_DIR, 'no-such-dir'), RULE_IDS)).toEqual([]);
    });
});

describe('review gate (REVIEWED_FRAMEWORKS, decisions 0022 and 0025)', () => {
    it('lists the three reviewed frameworks and every mapping file in the repository', () => {
        expect(REVIEWED_FRAMEWORKS).toEqual(ALL_SLUGS);
        for (const name of readdirSync(FRAMEWORKS_DIR)) expect(REVIEWED_FRAMEWORKS).toContain(name.replace(/\.yaml$/, ''));
        // The default list is the one the site data script passes.
        expect(loadFrameworks(FRAMEWORKS_DIR, RULE_IDS).map((f) => f.slug)).toEqual(ALL_SLUGS);
    });

    it('fails the load for a file whose slug has not passed review, even a valid one, naming the file', () => {
        const files = { 'nist-csf.yaml': nist(NIST_OK), 'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')) };
        // Valid when the slug is reviewed ...
        expect(withFiles(files, (dir) => loadFrameworks(dir, RULE_IDS, undefined, ALL_SLUGS)).map((f) => f.slug)).toEqual(['nist-csf', 'cis']);
        // Omitting CIS from the reviewed list makes the same file a load error.
        const problems = withFiles(files, (dir) => {
            try {
                loadFrameworks(dir, RULE_IDS, undefined, ['nist-csf', 'pci-dss']);
            } catch (e) {
                expect(e).toBeInstanceOf(FrameworkError);
                return (e as FrameworkError).problems;
            }
            return [];
        });
        expect(problems).toEqual(['frameworks/cis.yaml: framework cis has not passed review; add it to REVIEWED_FRAMEWORKS only after review']);
        expect(unreviewedMessage('cis')).toBe('framework cis has not passed review; add it to REVIEWED_FRAMEWORKS only after review');
    });

    it('checks the file name, before parsing, so a broken or misnamed file is held back too', () => {
        const problems = withFiles({ 'pci-dss.yaml': 'not: [valid' }, (dir) => {
            try {
                loadFrameworks(dir, RULE_IDS, undefined, ['nist-csf']);
            } catch (e) {
                return (e as FrameworkError).problems;
            }
            return [];
        });
        expect(problems).toEqual(['frameworks/pci-dss.yaml: framework pci-dss has not passed review; add it to REVIEWED_FRAMEWORKS only after review']);
    });

    it('the site and rules-default share one reviewed list', async () => {
        const shared = await import('../../packages/rules-default/src/reviewed-frameworks.mjs');
        expect(REVIEWED_FRAMEWORKS).toBe(shared.REVIEWED_FRAMEWORKS); // same array object, re-exported by flags.mjs
        // An assignment to the name, with or without a type annotation (": readonly string[]") and
        // whatever the value, or a re-export under the name. The regex text below does not match
        // itself, so this test file is not reported.
        const definition = 'REVIEWED_FRAMEWORKS\\s*(:[^=]*)?=([^=>]|$)|as\\s+REVIEWED_FRAMEWORKS\\b';
        const defs = spawnSync('git', ['grep', '--untracked', '-lE', definition], { cwd: join(import.meta.dir, '..', '..'), encoding: 'utf8' }).stdout.trim().split('\n');
        expect(defs).toEqual(['packages/rules-default/src/reviewed-frameworks.mjs']);
    });
});

describe('NIST CSF 2.0 subcategory ids', () => {
    it('are the 106 ids of CSWP 29', () => {
        expect(CSF2_IDS.size).toBe(106);
        for (const id of CSF2_IDS) expect(id).toMatch(/^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$/);
        expect(CSF2_IDS.has('PR.AA-05')).toBe(true);
        expect(CSF2_IDS.has('GV.OC-01')).toBe(true);
    });

    it('reject a CSF 1.1 id of either form', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AC-1', 'x', rule('NET-MGMT-001', NIST_URL))) }), 'nist-csf.yaml', 'controls[0] PR.AC-1', 'NIST CSF 2.0 subcategory id');
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AC-01', 'x', rule('NET-MGMT-001', NIST_URL))) }), 'nist-csf.yaml', 'controls[0] PR.AC-01');
    });
});

describe('requirement numbers (pci-dss slug format, fixture framework)', () => {
    it('accept requirement and Appendix A numbers', () => {
        for (const id of ['9.9.9', '1.99', '12.99.9', 'A1.9.9', 'A3.9']) {
            expect(problemsFor({ 'pci-dss.yaml': req(control(id, 'Label', rule('NET-MGMT-001', REQ_URL))) })).toEqual([]);
        }
    });

    it('reject a bare principal requirement and numbers outside 1-12 and A1-A3', () => {
        expectOne(problemsFor({ 'pci-dss.yaml': req(control('8', 'Label', rule('NET-MGMT-001', REQ_URL))) }), 'pci-dss.yaml', 'controls[0] 8', 'PCI DSS requirement number');
        for (const id of ['13.1', 'A4.1', '9.9.9.9.9', 'B1.1']) {
            expect(problemsFor({ 'pci-dss.yaml': req(control(id, 'Label', rule('NET-MGMT-001', REQ_URL))) })).toHaveLength(1);
        }
    });
});

describe('benchmarks (cis slug format, fixture framework)', () => {
    it('load: each control names a declared benchmark', () => {
        const [c] = load({ 'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')) });
        expect(c?.controls.slice(0, 1)).toEqual([
            { id: '1.1.1', title: 'Example recommendation', benchmark: 'example-bench-a', rules: [{ id: 'NET-AAA-003', note: 'Checks that SSH is the only remote login transport.', checked: { against: BENCH_A_L1, date: '2026-12-05' } }] },
        ]);
        expect(c?.benchmarks?.[0]).toEqual({ id: 'example-bench-a', name: 'Example Benchmark A', version: 'v1.0.0', listings: [{ level: 1, title: 'Example Benchmark A v1.0.0 L1', url: BENCH_A_L1 }, { level: 2, title: 'Example Benchmark A v1.0.0 L2', url: BENCH_A_L2 }], vendors: ['cisco-ios'] });
    });

    it('reject a control in a benchmark the file does not declare', () => {
        const problems = problemsFor({ 'cis.yaml': bench(BENCH_OK + control('1.1.2', 'x', rule('NET-AAA-003', BENCH_A_L1), 'example-bench-c')) });
        expect(problems.some((p) => p.startsWith('frameworks/cis.yaml: controls[1] example-bench-c 1.1.2: benchmark example-bench-c is not declared'))).toBe(true);
    });

    it('reject a control without a benchmark', () => {
        const nx = control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b');
        expectOne(problemsFor({ 'cis.yaml': bench(BENCH_OK + nx + control('1.1.2', 'x', rule('NET-AAA-003', BENCH_A_L1))) }), 'cis.yaml', 'controls[2] 1.1.2', '"benchmark" is required');
    });

    it('check against a listing of the control\'s own benchmark (either level)', () => {
        expect(problemsFor({ 'cis.yaml': bench(control('1.1.1', 'x', rule('NET-AAA-003', BENCH_A_L2), 'example-bench-a')) })).toEqual(
            ['frameworks/cis.yaml: benchmark example-bench-b: has no controls; declare a benchmark only with at least one mapped control'],
        );
        const both = BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b');
        expect(problemsFor({ 'cis.yaml': bench(both) })).toEqual([]);
        expectOne(
            problemsFor({ 'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_A_L1), 'example-bench-b')) }),
            'cis.yaml',
            'controls[1] example-bench-b 2.1.1 rules[0] NET-MGMT-003',
            '"checked.against" must be the source url',
        );
    });

    it('accept arista-eos and reject a vendor that is not a site vendor id', () => {
        expect(problemsFor({ 'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')) })).toEqual([]);
        const bad = BENCH_HEAD.replace('vendors: [cisco-ios]', 'vendors: [cisco-iosxe]');
        expectOne(problemsFor({ 'cis.yaml': `${bad}controls:\n${BENCH_OK}${control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')}` }), 'cis.yaml', 'benchmarks[0] example-bench-a', 'vendor cisco-iosxe is not a site vendor id');
    });

    it('take vendor ids from the caller when given', () => {
        const files = { 'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')) };
        expect(() => withFiles(files, (dir) => loadFrameworks(dir, RULE_IDS, new Set(['cisco-ios']), ALL_SLUGS))).toThrow(/vendor cisco-nxos is not a site vendor id/);
    });

    it('reject duplicate control ids within a benchmark, not across benchmarks', () => {
        const twice = BENCH_OK + control('1.1.1', 'again', rule('NET-MGMT-001', BENCH_A_L1), 'example-bench-a') + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b');
        expectOne(problemsFor({ 'cis.yaml': bench(twice) }), 'cis.yaml', 'controls[1] example-bench-a 1.1.1', 'duplicate control id 1.1.1 in benchmark example-bench-a');
        const across = BENCH_OK + control('1.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b');
        expect(problemsFor({ 'cis.yaml': bench(across) })).toEqual([]);
    });

    it('reject a benchmark version not in display form, and a top-level version', () => {
        const files = (head: string) => ({ 'cis.yaml': `${head}controls:\n${BENCH_OK}${control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')}` });
        expectOne(problemsFor(files(BENCH_HEAD.replace('"v1.0.0"', '"1.0.0"'))), 'cis.yaml', 'benchmarks[0] example-bench-a', '"version" must be the display form, like "v2.2.2"');
        expectOne(problemsFor(files(BENCH_HEAD.replace('name: Example Benchmarks', 'name: Example Benchmarks\nversion: "v1.0.0"'))), 'cis.yaml', 'unknown key "version"');
    });

    it('reject a listing without its page title, with a banned word in it, or with a level other than 1 or 2', () => {
        const files = (head: string) => ({ 'cis.yaml': `${head}controls:\n${BENCH_OK}${control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')}` });
        expectOne(problemsFor(files(BENCH_HEAD.replace('title: "Example Benchmark A v1.0.0 L2", ', ''))), 'cis.yaml', 'benchmarks[0] example-bench-a listings[1]', '"title" is required');
        expectOne(problemsFor(files(BENCH_HEAD.replace('v1.0.0 L2"', 'v1.0.0 L2 coverage"'))), 'cis.yaml', 'benchmarks[0] example-bench-a listings[1]', '"title" uses the banned word "coverage"');
        expectOne(problemsFor(files(BENCH_HEAD.replace('level: 2,', 'level: 3,'))), 'cis.yaml', 'benchmarks[0] example-bench-a listings[1]', '"level" must be 1 or 2');
    });

    it('reject an unquoted number that YAML reads as a float', () => {
        const unquoted = BENCH_OK.replace('id: "1.1.1"', 'id: 1.10');
        expectOne(problemsFor({ 'cis.yaml': bench(unquoted + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')) }), 'cis.yaml', 'controls[0]', '"id" must be a quoted string');
    });
});

describe('rule entries', () => {
    it('reject a rule id that is not a rule in this repository', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-NOPE-999', NIST_URL))) }), 'nist-csf.yaml', 'controls[0] PR.AA-05 rules[0] NET-NOPE-999', 'not a rule in this repository');
    });

    it('reject an entry with no checked record', () => {
        const unchecked = `${NIST_HEAD}controls:\n  - id: PR.AA-05\n    title: x\n    rules:\n      - id: NET-MGMT-001\n        note: A note.\n`;
        expectOne(problemsFor({ 'nist-csf.yaml': unchecked }), 'nist-csf.yaml', 'controls[0] PR.AA-05 rules[0] NET-MGMT-001', '"checked" is required');
    });

    it('reject checked.against that is not https://', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-MGMT-001', 'http://doi.org/10.6028/NIST.CSWP.29'))) }), 'nist-csf.yaml', 'rules[0] NET-MGMT-001', '"checked.against" must start with https://');
    });

    it('reject checked.against that is not the framework source', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-MGMT-001', REQ_URL))) }), 'nist-csf.yaml', 'rules[0] NET-MGMT-001', `must be the source url (${NIST_URL})`);
    });

    it('reject a bad checked date', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-MGMT-001', NIST_URL, 'A note.', '5 Dec 2026'))) }), 'nist-csf.yaml', 'rules[0] NET-MGMT-001', 'YYYY-MM-DD');
    });

    it('reject the same rule twice under one control, not under two', () => {
        const twice = control('PR.AA-05', 'x', rule('NET-MGMT-001', NIST_URL) + rule('NET-MGMT-001', NIST_URL));
        expectOne(problemsFor({ 'nist-csf.yaml': nist(twice) }), 'nist-csf.yaml', 'controls[0] PR.AA-05 rules[1] NET-MGMT-001', 'listed twice under this control');
        const two = NIST_OK + control('PR.PS-01', 'y', rule('NET-MGMT-001', NIST_URL));
        expect(problemsFor({ 'nist-csf.yaml': nist(two) })).toEqual([]);
    });

    for (const word of ['compliant', 'Compliance', 'coverage', 'covers', 'certified', 'audit-ready', 'satisfies']) {
        it(`reject "${word}" in a note and in a title`, () => {
            expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-MGMT-001', NIST_URL, `This ${word} the control.`))) }), 'nist-csf.yaml', 'rules[0] NET-MGMT-001', `"note" uses the banned word "${word}"`);
            expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', `Keep ${word} records`, rule('NET-MGMT-001', NIST_URL))) }), 'nist-csf.yaml', 'controls[0] PR.AA-05', `"title" uses the banned word "${word}"`);
        });
    }

    it('reject former-offering words in a note', () => {
        for (const word of ['paid', 'commercial', 'tier', 'professional', 'subscription', 'licence', 'license']) {
            expectOne(problemsFor({ 'nist-csf.yaml': nist(control('PR.AA-05', 'x', rule('NET-MGMT-001', NIST_URL, `A ${word} note.`))) }), 'nist-csf.yaml', `"note" uses the banned word "${word}"`);
        }
    });
});

describe('controls and files', () => {
    it('reject a control with no rules', () => {
        const empty = `${NIST_HEAD}controls:\n  - id: PR.AA-05\n    title: x\n    rules: []\n`;
        expectOne(problemsFor({ 'nist-csf.yaml': empty }), 'nist-csf.yaml', 'controls[0] PR.AA-05', '"rules" must be a non-empty list');
    });

    it('reject duplicate control ids in a framework', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(NIST_OK + NIST_OK) }), 'nist-csf.yaml', 'controls[1] PR.AA-05', 'duplicate control id PR.AA-05');
        expectOne(problemsFor({ 'pci-dss.yaml': req(REQ_OK + REQ_OK) }), 'pci-dss.yaml', 'controls[1] 9.9.9', 'duplicate control id 9.9.9');
    });

    it('hold version in display form: "2.0" for NIST, "v<n>.<n>" for the pci-dss format', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': nist(NIST_OK).replace('"2.0"', '"v2.0"') }), 'nist-csf.yaml', '"version" must be the display form, like "2.0"');
        expectOne(problemsFor({ 'pci-dss.yaml': req(REQ_OK).replace('"v9.9.9"', '"9.9.9"') }), 'pci-dss.yaml', '"version" must be the display form, like "v4.0.1"');
    });

    it('reject a draft key in a public file', () => {
        const withRationale = NIST_OK.replace('        checked:', '        rationale: CSWP 29 p. 22.\n        checked:');
        expectOne(problemsFor({ 'nist-csf.yaml': nist(withRationale) }), 'nist-csf.yaml', 'rules[0] NET-MGMT-001', 'unknown key "rationale"');
        expectOne(problemsFor({ 'nist-csf.yaml': `${nist(NIST_OK)}unmapped: []\n` }), 'nist-csf.yaml', 'unknown key "unmapped"');
    });

    it('reject a file whose name is not its slug, and an unknown slug', () => {
        // Past the review gate (which reads the file name), the slug inside the file decides.
        const names = [...ALL_SLUGS, 'nist', 'iso'];
        expectOne(problemsFor({ 'nist.yaml': nist(NIST_OK) }, names), 'nist.yaml', 'must be named nist-csf.yaml');
        expectOne(problemsFor({ 'iso.yaml': nist(NIST_OK).replace('framework: nist-csf', 'framework: iso-27001') }, names), 'iso.yaml', '"framework" must be one of nist-csf, pci-dss, cis');
    });

    it('reject a source that is not https', () => {
        expectOne(problemsFor({ 'nist-csf.yaml': `framework: nist-csf\nname: N\nversion: "2.0"\nsource: { title: T, url: "http://x.example" }\ncontrols: []\n` }), 'nist-csf.yaml', 'source', 'must start with https://');
    });

    it('report every problem across files at once', () => {
        const problems = problemsFor({
            'nist-csf.yaml': nist(control('PR.AC-1', 'x', rule('NET-MGMT-001', NIST_URL))),
            'pci-dss.yaml': req(control('8', 'x', rule('NET-MGMT-001', REQ_URL))),
        });
        expect(problems).toHaveLength(2);
    });
});

describe('frameworkRefsByRule', () => {
    const files = {
        'nist-csf.yaml': nist(NIST_OK + control('PR.PS-01', 'Configuration management practices are established and applied', rule('NET-MGMT-001', NIST_URL, 'Another note.') + rule('NET-MGMT-003', NIST_URL))),
        'pci-dss.yaml': req(REQ_OK),
        'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')),
    };
    const refs = frameworkRefsByRule(load(files));

    it('gives one ref per (rule, control), in framework then file order', () => {
        expect(refs.get('NET-MGMT-001')?.map((r) => `${r.framework} ${r.controlId}`)).toEqual(['nist-csf PR.AA-05', 'nist-csf PR.PS-01', 'pci-dss 9.9.9']);
        expect(refs.get('NET-MGMT-003')?.map((r) => `${r.framework} ${r.controlId}`)).toEqual(['nist-csf PR.PS-01', 'cis 2.1.1']);
        expect(refs.get('NET-AAA-003')).toHaveLength(1);
        expect(refs.has('CISCO-SEC-001')).toBe(false);
    });

    it('carries the framework name, version and source', () => {
        expect(refs.get('NET-MGMT-001')?.[2]).toEqual({
            framework: 'pci-dss',
            frameworkName: 'Example Requirements',
            version: 'v9.9.9',
            controlId: '9.9.9',
            controlTitle: 'Example requirement label',
            note: 'Checks that SSH is the only remote login transport.',
            checkedAgainst: { title: 'Example Requirements v9.9.9, example.org', url: REQ_URL },
            date: '2026-12-05',
        });
        expect(refs.get('NET-MGMT-001')?.[0]).toMatchObject({ frameworkName: 'NIST Cybersecurity Framework', version: '2.0', checkedAgainst: { url: NIST_URL } });
    });

    it('gives a benchmark ref its benchmark name and version and the listing it was checked against', () => {
        expect(refs.get('NET-AAA-003')?.[0]).toEqual({
            framework: 'cis',
            frameworkName: 'Example Benchmarks',
            version: 'v1.0.0',
            controlId: '1.1.1',
            controlTitle: 'Example recommendation',
            note: 'Checks that SSH is the only remote login transport.',
            // The listing page's own title, not one built from the benchmark.
            checkedAgainst: { title: 'Example Benchmark A v1.0.0 L1', url: BENCH_A_L1 },
            date: '2026-12-05',
            benchmark: 'Example Benchmark A',
            // The level of that listing: the rule page shows it next to the benchmark.
            level: 1,
        });
    });

    it('gives the mapped rules in the repository their checked NIST CSF refs', () => {
        // Mappings arrive with their checks (decision 0022 §6): NIST CSF 2.0 first.
        const nist = [...frameworkRefsByRule(loadFrameworks(FRAMEWORKS_DIR, RULE_IDS)).values()].flat().filter((r) => r.framework === 'nist-csf');
        expect(nist.length).toBeGreaterThan(0);
        // Left out (2026-12-15): on most IOS platforms no log destination keeps records by default.
        const bgp005 = frameworkRefsByRule(loadFrameworks(FRAMEWORKS_DIR, RULE_IDS)).get('CISCO-BGP-005') ?? [];
        expect(bgp005.some((r) => r.framework === 'nist-csf' && r.controlId === 'PR.PS-04')).toBe(false);
        for (const ref of nist) {
            expect(CSF2_IDS.has(ref.controlId)).toBe(true);
            expect(ref.checkedAgainst).toEqual({ title: 'NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0', url: NIST_URL });
        }
    });

    it('gives the mapped rules in the repository their checked PCI DSS v4.0.1 refs', () => {
        const pci = [...frameworkRefsByRule(loadFrameworks(FRAMEWORKS_DIR, RULE_IDS)).values()].flat().filter((r) => r.framework === 'pci-dss');
        expect(pci).toHaveLength(40);
        for (const ref of pci) {
            expect(ref).toMatchObject({ frameworkName: 'PCI DSS', version: 'v4.0.1' });
            expect(ref.checkedAgainst).toEqual({ title: 'PCI DSS v4.0.1 (June 2024), PCI SSC Document Library', url: PCI_URL });
        }
    });

});

describe('site data helpers', () => {
    const frameworks = load({
        'nist-csf.yaml': nist(NIST_OK + control('PR.PS-01', 'y', rule('NET-MGMT-003', NIST_URL))),
        'cis.yaml': bench(BENCH_OK + control('2.1.1', 'y', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b')),
    });

    it('filterToRules drops absent rules, then empty controls and benchmarks', () => {
        const [n, c] = filterToRules(frameworks, new Set(['NET-MGMT-001', 'NET-AAA-003']));
        expect(n?.controls.map((x) => x.id)).toEqual(['PR.AA-05']);
        expect(c?.controls.map((x) => x.id)).toEqual(['1.1.1']);
        expect(c?.benchmarks?.map((b) => b.id)).toEqual(['example-bench-a']);
        expect(frameworks[1]?.benchmarks).toHaveLength(2);
    });

    it('benchmarkVendorProblems: a benchmark rule must apply to one of the benchmark vendors', () => {
        const vendors = new Map([['NET-AAA-003', ['cisco-ios']], ['NET-MGMT-003', ['cisco-ios', 'cisco-nxos']]]);
        expect(benchmarkVendorProblems(frameworks, vendors)).toEqual([]);
        vendors.set('NET-AAA-003', ['juniper-junos']);
        expect(benchmarkVendorProblems(frameworks, vendors)).toEqual([
            "frameworks/cis.yaml: example-bench-a 1.1.1: rule NET-AAA-003 applies to none of the benchmark's vendors (cisco-ios)",
        ]);
    });
});

describe('draft format check', () => {
    const DRAFT = `${NIST_HEAD}controls:
  - id: PR.AA-05
    title: Access permissions are managed
    rules:
      - id: NET-MGMT-001
        note: Checks that SSH is the only remote login transport.
        rationale: CSWP 29 names access permissions; SSH-only login limits who can reach the CLI.
unmapped:
  - { id: NET-MGMT-003, reason: No subcategory names the setting. }
`;

    function withDraft<T>(text: string, fn: (path: string) => T): T {
        const dir = mkdtempSync(join(tmpdir(), 'draft-'));
        try {
            const path = join(dir, 'nist-csf-draft.yaml');
            writeFileSync(path, text);
            return fn(path);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    const draftProblems = (text: string): string[] =>
        withDraft(text, (path) => {
            try {
                checkDraft(path, RULE_IDS);
            } catch (e) {
                expect(e).toBeInstanceOf(FrameworkError);
                return (e as FrameworkError).problems;
            }
            return [];
        });

    it('accepts rationale and unmapped, and adds a placeholder checked', () => {
        const { framework, unmapped } = withDraft(DRAFT, (path) => checkDraft(path, RULE_IDS));
        expect(framework.controls[0]?.rules[0]?.checked).toEqual({ against: NIST_URL, date: DRAFT_DATE });
        expect(unmapped).toEqual([{ id: 'NET-MGMT-003', reason: 'No subcategory names the setting.' }]);
    });

    it('points benchmark placeholders at the control\'s benchmark listing', () => {
        const entry = (id: string, benchId: string, ruleId: string): string =>
            `  - id: "${id}"\n    benchmark: ${benchId}\n    title: y\n    rules:\n      - { id: ${ruleId}, note: A note., rationale: Listing item ${id}. }\n`;
        const draft = bench(entry('1.1.1', 'example-bench-a', 'NET-AAA-003') + entry('2.1.1', 'example-bench-b', 'NET-MGMT-003'));
        const { framework } = withDraft(draft, (path) => checkDraft(path, RULE_IDS));
        expect(framework.controls.map((c) => c.rules[0]?.checked.against)).toEqual([BENCH_A_L1, BENCH_B_L1]);
    });

    it('stripDraft leaves its input unchanged', () => {
        const raw: unknown = Bun.YAML.parse(DRAFT);
        const before = JSON.stringify(raw);
        const problems: string[] = [];
        stripDraft(raw, 'x.yaml', problems);
        expect(JSON.stringify(raw)).toBe(before);
        expect(problems).toEqual([]);
    });

    it('runs the loader validation on the rest', () => {
        expectOneDraft(draftProblems(DRAFT.replace('PR.AA-05', 'PR.AC-01')), 'controls[0] PR.AC-01', 'NIST CSF 2.0 subcategory id');
        expectOneDraft(draftProblems(DRAFT.replace('Checks that', 'Satisfies the control and checks that')), '"note" uses the banned word');
    });

    it('rejects unknown, duplicate or mapped ids in unmapped, and a non-text rationale', () => {
        expectOneDraft(draftProblems(DRAFT.replace('id: NET-MGMT-003', 'id: NET-NOPE-1')), 'unmapped NET-NOPE-1', 'not a rule in this repository');
        expectOneDraft(draftProblems(DRAFT.replace('id: NET-MGMT-003', 'id: NET-MGMT-001')), 'unmapped NET-MGMT-001', 'also mapped');
        expectOneDraft(draftProblems(`${DRAFT}  - { id: NET-MGMT-003, reason: Again. }\n`), 'unmapped NET-MGMT-003', 'listed twice');
        expectOneDraft(draftProblems(DRAFT.replace(/rationale: .*/, 'rationale: [a, b]')), 'controls[0] rules[0]', '"rationale" must be a non-empty string');
    });

    function expectOneDraft(problems: string[], ...parts: string[]): void {
        expect(problems).toHaveLength(1);
        for (const part of parts) expect(problems[0]).toContain(part);
        expect(problems[0]).toStartWith('nist-csf-draft.yaml: ');
    }
});
