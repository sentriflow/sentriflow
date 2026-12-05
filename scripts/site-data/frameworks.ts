// Loader for the framework mapping files under `content/frameworks/` (decision 0022):
// one `<slug>.yaml` per framework, for the slugs of SPECS. A framework without a file is
// not an error; it is then not in the site data. Each maps SentriFlow rules to
// control-level ids of one framework, every mapping checked against a cited public
// source. Strict like content.ts: unknown keys, unknown rule ids, ids that do not
// exist in the cited version, unchecked entries and banned wording are load errors,
// and every problem names the file and the entry.
//
// File shapes (nist-csf and pci-dss):
//   framework: nist-csf            # slug = file name = page path /frameworks/<slug>/
//   name: NIST Cybersecurity Framework
//   version: "2.0"                 # display form, printed after the name (see VERSION_FORM)
//   source: { title: "...", url: "https://..." }
//   controls:
//     - id: PR.AA-05
//       title: "..."
//       rules:
//         - id: NET-MGMT-001
//           note: "..."
//           checked: { against: "<source.url>", date: "YYYY-MM-DD" }
// A CIS file has no top-level version or source. It declares `benchmarks` (id, name,
// version, listings [{level, title, url}], vendors [site vendor ids]), and each control names
// its benchmark (`benchmark: <id>`); `checked.against` is one of that benchmark's listings.
//
// Drafts (plan 1C Tasks 4, 6 and 8) add `rationale` to rule entries and a top-level
// `unmapped: [{id, reason}]`, and carry no `checked`. `checkDraft` is the format check:
// it strips those keys, adds a placeholder `checked`, and runs the same validation.
// From the repository root:
//   bun -e "import { checkDraft } from './scripts/site-data/frameworks'; import { allRules } from '@sentriflow/rules-default'; checkDraft(process.argv[1], new Set(allRules.map((r) => r.id)))" <draft.yaml>

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { REVIEWED_FRAMEWORKS } from '../../packages/rules-default/src/reviewed-frameworks.mjs';
import { FRAMEWORK_BANNED } from '../../packages/site/src/lib/text';
import { DATE, isObj, isStr, parseYaml, type Obj } from './content';
import type { FrameworkRef, Source } from './types';

export interface MappedRule {
    id: string;
    /** One sentence, our words: how the checked setting relates to the control. */
    note: string;
    checked: { against: string; date: string };
}

export interface FrameworkControl {
    id: string;
    title: string;
    /** CIS only: the id of a benchmark declared in the same file. */
    benchmark?: string;
    rules: MappedRule[];
}

/** A public recommendation listing of a CIS benchmark; Level 1 and Level 2 are separate pages. */
export interface BenchmarkListing {
    level: 1 | 2;
    /** The listing page's own title, as the page shows it: "Checked against <title>". */
    title: string;
    url: string;
}

export interface Benchmark {
    /** Kebab-case, e.g. `cis-cisco-ios-xe-17`. */
    id: string;
    name: string;
    /** Display form, e.g. "v2.2.2". */
    version: string;
    listings: BenchmarkListing[];
    /** Site vendor ids (vendors.yaml). */
    vendors: string[];
}

export interface Framework {
    slug: string;
    name: string;
    /** Absent for CIS, where each benchmark has its own. */
    version?: string;
    /** Absent for CIS, where each benchmark lists its own sources. */
    source?: Source;
    /** CIS only. */
    benchmarks?: Benchmark[];
    /** In file order. */
    controls: FrameworkControl[];
}

export class FrameworkError extends Error {
    readonly problems: string[];
    constructor(problems: string[]) {
        super(`Invalid framework mapping files:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
        this.name = 'FrameworkError';
        this.problems = problems;
    }
}

/** Placeholder `checked.date` that `stripDraft` adds; never a real check date. */
export const DRAFT_DATE = '2000-01-01';

/**
 * NIST CSF 2.0 subcategory ids (CSWP 29), one per line in csf2-subcategory-ids.txt.
 * A CSF 1.1 id such as PR.AC-01 is not in the list.
 */
export const CSF2_IDS: ReadonlySet<string> = new Set(
    readFileSync(join(import.meta.dir, 'csf2-subcategory-ids.txt'), 'utf8')
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l !== '' && !l.startsWith('#')),
);

/** PCI DSS v4.0.1 requirement numbers: 1–12 or Appendix A1–A3, then one to three levels ("2.2.7", "A2.1.1"). */
const PCI_ID = /^(?:[1-9]|1[0-2]|A[1-3])(?:\.\d{1,2}){1,3}$/;
/** CIS recommendation numbers ("1.1.1"). */
const CIS_ID = /^\d+(\.\d+){0,3}$/;
const KEBAB = /^[a-z0-9]+(-[a-z0-9]+)*$/;

/**
 * `version` holds the display form, printed verbatim after the name: NIST without a
 * "v" ("2.0", as CSWP 29 names CSF 2.0), PCI DSS and CIS with one ("v4.0.1", "v2.2.2"),
 * as their owners print them.
 */
const VERSION_FORM = { plain: /^\d+\.\d+$/, v: /^v\d+(\.\d+)+$/ } as const;

/** Words a note must not use, on top of FRAMEWORK_BANNED (preflight C7). */
export const NOTE_BANNED = /\b(paid|commercial|tiers?|professional|subscriptions?|licen[cs](e|es|ed|ing)?)\b/i;

interface Spec {
    idOk: (id: string) => boolean;
    idForm: string;
    /** For the top-level version (nist-csf, pci-dss) or each benchmark's (cis). */
    version: RegExp;
    versionForm: string;
    benchmarks: boolean;
}

const SPECS = {
    'nist-csf': {
        idOk: (id) => CSF2_IDS.has(id),
        idForm: 'a NIST CSF 2.0 subcategory id (CSWP 29), e.g. PR.AA-05',
        version: VERSION_FORM.plain,
        versionForm: 'like "2.0"',
        benchmarks: false,
    },
    'pci-dss': {
        idOk: (id) => PCI_ID.test(id),
        idForm: 'a PCI DSS requirement number, e.g. 2.2.7 or A2.1.1',
        version: VERSION_FORM.v,
        versionForm: 'like "v4.0.1"',
        benchmarks: false,
    },
    cis: {
        idOk: (id) => CIS_ID.test(id),
        idForm: 'a CIS recommendation number, e.g. 1.1.1',
        version: VERSION_FORM.v,
        versionForm: 'like "v2.2.2"',
        benchmarks: true,
    },
} as const satisfies Record<string, Spec>;

type Slug = keyof typeof SPECS;
/** Page order. */
const ORDER: readonly Slug[] = ['nist-csf', 'pci-dss', 'cis'];
const isSlug = (v: string): v is Slug => (ORDER as readonly string[]).includes(v);

interface Known {
    ruleIds: ReadonlySet<string>;
    /** Read only when a file declares benchmarks. */
    vendorIds: () => ReadonlySet<string>;
}

/** Collects problems for one file; `at` names the entry. */
class Report {
    constructor(
        readonly file: string,
        readonly problems: string[],
    ) {}

    add(at: string, message: string): void {
        this.problems.push(at === '' ? `${this.file}: ${message}` : `${this.file}: ${at}: ${message}`);
    }

    keys(obj: Obj, allowed: readonly string[], at: string): void {
        for (const key of Object.keys(obj)) {
            if (!allowed.includes(key)) this.add(at, `unknown key "${key}"`);
        }
    }

    /** A required non-empty string. YAML reads unquoted 1.10 as the number 1.1, so numbers get a hint. */
    text(obj: Obj, key: string, at: string): string | undefined {
        const v = obj[key];
        if (v === undefined) {
            this.add(at, `"${key}" is required`);
            return undefined;
        }
        if (typeof v === 'number') {
            this.add(at, `"${key}" must be a quoted string (YAML reads ${String(v)} as a number)`);
            return undefined;
        }
        if (!isStr(v)) {
            this.add(at, `"${key}" must be a non-empty string`);
            return undefined;
        }
        return v.trim();
    }

    https(url: string, key: string, at: string): boolean {
        if (url.startsWith('https://')) return true;
        this.add(at, `"${key}" must start with https:// (got ${url})`);
        return false;
    }

    /** Titles and names are shown on pages: no banned word. */
    shown(value: string, key: string, at: string): void {
        const m = FRAMEWORK_BANNED.exec(value);
        if (m) this.add(at, `"${key}" uses the banned word "${m[0]}"`);
    }

    note(value: string, at: string): void {
        this.shown(value, 'note', at);
        const m = NOTE_BANNED.exec(value);
        if (m) this.add(at, `"note" uses the banned word "${m[0]}"`);
    }
}

function readSource(v: unknown, r: Report): Source | undefined {
    if (!isObj(v)) {
        r.add('', '"source" is required: an object with title and url');
        return undefined;
    }
    r.keys(v, ['title', 'url'], 'source');
    const title = r.text(v, 'title', 'source');
    const url = r.text(v, 'url', 'source');
    if (title === undefined || url === undefined || !r.https(url, 'url', 'source')) return undefined;
    return { title, url };
}

function readBenchmarks(v: unknown, r: Report, known: Known): Benchmark[] {
    if (!Array.isArray(v)) {
        r.add('', '"benchmarks" must be a list (empty when none)');
        return [];
    }
    const out: Benchmark[] = [];
    const ids = new Set<string>();
    v.forEach((item: unknown, i) => {
        let at = `benchmarks[${i}]`;
        if (!isObj(item)) {
            r.add(at, 'must be an object');
            return;
        }
        const id = r.text(item, 'id', at);
        if (id !== undefined) {
            at = `${at} ${id}`;
            if (!KEBAB.test(id)) r.add(at, '"id" must be kebab-case');
            if (ids.has(id)) r.add(at, `duplicate benchmark id ${id}`);
            ids.add(id);
        }
        r.keys(item, ['id', 'name', 'version', 'listings', 'vendors'], at);
        const name = r.text(item, 'name', at);
        if (name !== undefined) r.shown(name, 'name', at);
        const version = r.text(item, 'version', at);
        if (version !== undefined && !SPECS.cis.version.test(version)) r.add(at, `"version" must be the display form, ${SPECS.cis.versionForm} (got ${version})`);

        const listings: BenchmarkListing[] = [];
        if (!Array.isArray(item.listings) || item.listings.length === 0) {
            r.add(at, '"listings" must be a non-empty list of {level, title, url}');
        } else {
            const levels = new Set<number>();
            const urls = new Set<string>();
            item.listings.forEach((l: unknown, j) => {
                const lat = `${at} listings[${j}]`;
                if (!isObj(l)) {
                    r.add(lat, 'must be an object with level, title and url');
                    return;
                }
                r.keys(l, ['level', 'title', 'url'], lat);
                const level = l.level;
                const title = r.text(l, 'title', lat);
                if (title !== undefined) r.shown(title, 'title', lat);
                const url = r.text(l, 'url', lat);
                if (level !== 1 && level !== 2) r.add(lat, '"level" must be 1 or 2');
                if (url !== undefined && r.https(url, 'url', lat)) {
                    if (urls.has(url)) r.add(lat, `duplicate listing url ${url}`);
                    urls.add(url);
                }
                if (level === 1 || level === 2) {
                    if (levels.has(level)) r.add(lat, `duplicate listing for level ${level}`);
                    levels.add(level);
                    if (title !== undefined && url !== undefined) listings.push({ level, title, url });
                }
            });
        }

        const vendors: string[] = [];
        if (!Array.isArray(item.vendors) || item.vendors.length === 0 || !item.vendors.every(isStr)) {
            r.add(at, '"vendors" must be a non-empty list of site vendor ids');
        } else {
            const valid = known.vendorIds();
            for (const vendor of item.vendors as string[]) {
                if (!valid.has(vendor)) r.add(at, `vendor ${vendor} is not a site vendor id (vendors.yaml)`);
                else if (vendors.includes(vendor)) r.add(at, `duplicate vendor ${vendor}`);
                else vendors.push(vendor);
            }
        }
        if (id !== undefined && name !== undefined && version !== undefined) out.push({ id, name, version, listings, vendors });
    });
    return out;
}

function readDate(v: unknown): string | undefined {
    // YAML reads an unquoted 2026-12-01 as a date; keep the text form.
    const date = v instanceof Date ? v.toISOString().slice(0, 10) : v;
    return typeof date === 'string' && DATE.test(date) ? date : undefined;
}

/** `allowed`: the urls `checked.against` may name; undefined when the file's source or the control's benchmark is itself in error. */
function readRules(v: unknown, at: string, allowed: readonly string[] | undefined, r: Report, known: Known): MappedRule[] {
    if (!Array.isArray(v) || v.length === 0) {
        r.add(at, '"rules" must be a non-empty list: a control is listed only with at least one checked rule');
        return [];
    }
    const out: MappedRule[] = [];
    const seen = new Set<string>();
    v.forEach((item: unknown, j) => {
        let rat = `${at} rules[${j}]`;
        if (!isObj(item)) {
            r.add(rat, 'must be an object with id, note and checked');
            return;
        }
        const id = r.text(item, 'id', rat);
        if (id !== undefined) {
            rat = `${rat} ${id}`;
            if (!known.ruleIds.has(id)) r.add(rat, `${id} is not a rule in this repository`);
            if (seen.has(id)) r.add(rat, `${id} is listed twice under this control`);
            seen.add(id);
        }
        r.keys(item, ['id', 'note', 'checked'], rat);
        const note = r.text(item, 'note', rat);
        if (note !== undefined) r.note(note, rat);

        let checked: MappedRule['checked'] | undefined;
        const c = item.checked;
        if (c === undefined) {
            r.add(rat, '"checked" is required: { against: <source url>, date: YYYY-MM-DD }; only checked mappings are published');
        } else if (!isObj(c)) {
            r.add(rat, '"checked" must be an object with against and date');
        } else {
            r.keys(c, ['against', 'date'], `${rat} checked`);
            const against = r.text(c, 'against', `${rat} checked`);
            const date = readDate(c.date);
            if (date === undefined) r.add(rat, '"checked.date" must be YYYY-MM-DD');
            if (against !== undefined && r.https(against, 'checked.against', rat)) {
                if (allowed !== undefined && !allowed.includes(against)) {
                    r.add(rat, `"checked.against" must be ${allowed.length === 1 ? 'the source url' : 'one of the source urls'} (${allowed.join(', ')}); got ${against}`);
                } else if (allowed !== undefined && date !== undefined) {
                    checked = { against, date };
                }
            }
        }
        if (id !== undefined && note !== undefined && checked !== undefined) out.push({ id, note, checked });
    });
    return out;
}

/** Validate one parsed file. `file` names it in problems. */
function readFramework(raw: unknown, file: string, known: Known, problems: string[]): Framework | undefined {
    const r = new Report(file, problems);
    if (!isObj(raw)) {
        r.add('', 'must be a mapping with framework, name and controls');
        return undefined;
    }
    const slug = r.text(raw, 'framework', '');
    const name = r.text(raw, 'name', '');
    if (slug === undefined || name === undefined) return undefined;
    if (!isSlug(slug)) {
        r.add('', `"framework" must be one of ${ORDER.join(', ')} (got ${slug})`);
        return undefined;
    }
    r.shown(name, 'name', '');
    const spec: Spec = SPECS[slug];
    const fw: Framework = { slug, name, controls: [] };

    const benchById = new Map<string, Benchmark>();
    if (spec.benchmarks) {
        r.keys(raw, ['framework', 'name', 'benchmarks', 'controls'], '');
        fw.benchmarks = readBenchmarks(raw.benchmarks, r, known);
        for (const b of fw.benchmarks) benchById.set(b.id, b);
    } else {
        r.keys(raw, ['framework', 'name', 'version', 'source', 'controls'], '');
        const version = r.text(raw, 'version', '');
        if (version !== undefined) {
            if (spec.version.test(version)) fw.version = version;
            else r.add('', `"version" must be the display form, ${spec.versionForm} (got ${version})`);
        }
        const source = readSource(raw.source, r);
        if (source !== undefined) fw.source = source;
    }

    if (!Array.isArray(raw.controls)) {
        r.add('', '"controls" must be a list (empty when none)');
        return undefined;
    }
    const controlKeys = new Set<string>();
    const usedBenchmarks = new Set<string>();
    raw.controls.forEach((item: unknown, i) => {
        let at = `controls[${i}]`;
        if (!isObj(item)) {
            r.add(at, 'must be an object');
            return;
        }
        const id = r.text(item, 'id', at);
        const benchmark = spec.benchmarks ? r.text(item, 'benchmark', id === undefined ? at : `${at} ${id}`) : undefined;
        if (benchmark !== undefined) at = `${at} ${benchmark}`;
        if (id !== undefined) at = `${at} ${id}`;
        r.keys(item, spec.benchmarks ? ['id', 'benchmark', 'title', 'rules'] : ['id', 'title', 'rules'], at);
        let bench: Benchmark | undefined;
        if (benchmark !== undefined) {
            bench = benchById.get(benchmark);
            if (bench === undefined) r.add(at, `benchmark ${benchmark} is not declared in "benchmarks"`);
            usedBenchmarks.add(benchmark);
        }
        if (id !== undefined) {
            if (!spec.idOk(id)) r.add(at, `"id" must be ${spec.idForm} (got ${id})`);
            const key = `${benchmark ?? ''}/${id}`;
            if (controlKeys.has(key)) r.add(at, `duplicate control id ${id}${benchmark === undefined ? '' : ` in benchmark ${benchmark}`}`);
            controlKeys.add(key);
        }
        const title = r.text(item, 'title', at);
        if (title !== undefined) r.shown(title, 'title', at);

        const allowed = spec.benchmarks ? bench?.listings.map((l) => l.url) : fw.source === undefined ? undefined : [fw.source.url];
        const rules = readRules(item.rules, at, allowed, r, known);
        if (id !== undefined && title !== undefined && rules.length > 0) {
            fw.controls.push(benchmark === undefined ? { id, title, rules } : { id, title, benchmark, rules });
        }
    });
    for (const b of fw.benchmarks ?? []) {
        if (!usedBenchmarks.has(b.id)) r.add(`benchmark ${b.id}`, 'has no controls; declare a benchmark only with at least one mapped control');
    }
    return fw;
}

function vendorIdsFrom(path: string, problems: string[]): () => ReadonlySet<string> {
    let ids: Set<string> | undefined;
    return () => {
        if (ids !== undefined) return ids;
        ids = new Set();
        if (!existsSync(path)) {
            problems.push(`vendors.yaml: file is missing (${path}); benchmark vendors are checked against it`);
            return ids;
        }
        const raw = parseYaml(readFileSync(path, 'utf8'), 'vendors.yaml', problems);
        if (Array.isArray(raw)) {
            for (const v of raw as unknown[]) if (isObj(v) && isStr(v.id)) ids.add(v.id);
        }
        return ids;
    };
}

function knownFrom(activeRuleIds: ReadonlySet<string>, vendorIds: ReadonlySet<string> | undefined, vendorsFile: string, problems: string[]): Known {
    return { ruleIds: activeRuleIds, vendorIds: vendorIds === undefined ? vendorIdsFrom(vendorsFile, problems) : () => vendorIds };
}

/**
 * Read and validate every `<slug>.yaml` under `dir` (content/frameworks). A missing
 * directory means no frameworks. Rule ids must be in `activeRuleIds` (this repository's
 * rules); benchmark vendors must be in `vendorIds`, by default the ids in the content
 * directory's vendors.yaml (`dir/../vendors.yaml`). A file whose slug (file name) is
 * not in `reviewed`, by default REVIEWED_FRAMEWORKS (packages/rules-default/src/reviewed-frameworks.mjs),
 * is a load error: a framework is added to that list only after its independent review
 * passes (decisions 0022, 0025). Throws FrameworkError listing every problem. Returns
 * frameworks in page order: NIST CSF, PCI DSS, CIS.
 */
export function loadFrameworks(
    dir: string,
    activeRuleIds: ReadonlySet<string>,
    vendorIds?: ReadonlySet<string>,
    reviewed: readonly string[] = REVIEWED_FRAMEWORKS,
): Framework[] {
    if (!existsSync(dir)) return [];
    const problems: string[] = [];
    const known = knownFrom(activeRuleIds, vendorIds, join(dir, '..', 'vendors.yaml'), problems);
    const found = new Map<string, Framework>();
    for (const name of readdirSync(dir).filter((f) => f.endsWith('.yaml')).sort()) {
        const file = `frameworks/${name}`;
        const slug = name.slice(0, -'.yaml'.length);
        if (!reviewed.includes(slug)) {
            problems.push(`${file}: ${unreviewedMessage(slug)}`);
            continue;
        }
        const before = problems.length;
        const parsed = parseYaml(readFileSync(join(dir, name), 'utf8'), file, problems);
        if (problems.length > before) continue;
        const fw = readFramework(parsed, file, known, problems);
        if (fw === undefined) continue;
        if (`${fw.slug}.yaml` !== name) problems.push(`${file}: "framework" is ${fw.slug}, so the file must be named ${fw.slug}.yaml`);
        else found.set(fw.slug, fw);
    }
    if (problems.length > 0) throw new FrameworkError(problems);
    return ORDER.flatMap((slug) => found.get(slug) ?? []);
}

/** Why a framework file whose slug is not in REVIEWED_FRAMEWORKS fails the load. */
export function unreviewedMessage(slug: string): string {
    return `framework ${slug} has not passed review; add it to REVIEWED_FRAMEWORKS only after review`;
}

/** The Source a CIS listing stands for: "Checked against <the listing page's own title>". */
export function listingSource(listing: BenchmarkListing): Source {
    return { title: listing.title, url: listing.url };
}

/** One FrameworkRef per (rule, control), keyed by rule id, in framework then file order. */
export function frameworkRefsByRule(frameworks: Framework[]): Map<string, FrameworkRef[]> {
    const out = new Map<string, FrameworkRef[]>();
    for (const fw of frameworks) {
        const benches = new Map((fw.benchmarks ?? []).map((b) => [b.id, b]));
        for (const c of fw.controls) {
            const bench = c.benchmark === undefined ? undefined : benches.get(c.benchmark);
            if (c.benchmark !== undefined && bench === undefined) throw new Error(`${fw.slug}: control ${c.id} names undeclared benchmark ${c.benchmark}`);
            for (const m of c.rules) {
                let checkedAgainst: Source | undefined;
                let level: 1 | 2 | undefined;
                if (bench !== undefined) {
                    const listing = bench.listings.find((l) => l.url === m.checked.against);
                    if (listing !== undefined) {
                        checkedAgainst = listingSource(listing);
                        level = listing.level;
                    }
                } else if (fw.source?.url === m.checked.against) {
                    checkedAgainst = fw.source;
                }
                const version = bench?.version ?? fw.version;
                if (checkedAgainst === undefined || version === undefined) {
                    throw new Error(`${fw.slug}: control ${c.id}, rule ${m.id}: no source or version (load frameworks with loadFrameworks)`);
                }
                const ref: FrameworkRef = {
                    framework: fw.slug,
                    frameworkName: fw.name,
                    version,
                    controlId: c.id,
                    controlTitle: c.title,
                    note: m.note,
                    checkedAgainst,
                    date: m.checked.date,
                };
                if (bench !== undefined) ref.benchmark = bench.name;
                if (level !== undefined) ref.level = level;
                const list = out.get(m.id);
                if (list === undefined) out.set(m.id, [ref]);
                else list.push(ref);
            }
        }
    }
    return out;
}

/**
 * The frameworks restricted to `ruleIds` (for site data: the rules the engine root
 * exposes, preflight A5). Drops rule entries outside the set, then controls left with
 * no rules, then benchmarks left with no controls, so no empty row survives.
 */
export function filterToRules(frameworks: Framework[], ruleIds: ReadonlySet<string>): Framework[] {
    return frameworks.map((fw) => {
        const controls = fw.controls
            .map((c) => ({ ...c, rules: c.rules.filter((m) => ruleIds.has(m.id)) }))
            .filter((c) => c.rules.length > 0);
        if (fw.benchmarks === undefined) return { ...fw, controls };
        const used = new Set(controls.map((c) => c.benchmark));
        return { ...fw, controls, benchmarks: fw.benchmarks.filter((b) => used.has(b.id)) };
    });
}

/**
 * Each rule mapped to a CIS control must apply to at least one of the benchmark's
 * vendors (preflight E4). `ruleVendors` maps rule id to its site vendor ids
 * (SiteRule.vendors). Returns one problem per mismatch; site data decides to throw.
 */
export function benchmarkVendorProblems(frameworks: Framework[], ruleVendors: ReadonlyMap<string, readonly string[]>): string[] {
    const problems: string[] = [];
    for (const fw of frameworks) {
        const benches = new Map((fw.benchmarks ?? []).map((b) => [b.id, b]));
        for (const c of fw.controls) {
            const bench = c.benchmark === undefined ? undefined : benches.get(c.benchmark);
            if (bench === undefined) continue;
            for (const m of c.rules) {
                const vendors = ruleVendors.get(m.id) ?? [];
                if (!vendors.some((v) => bench.vendors.includes(v))) {
                    problems.push(`frameworks/${fw.slug}.yaml: ${bench.id} ${c.id}: rule ${m.id} applies to none of the benchmark's vendors (${bench.vendors.join(', ')})`);
                }
            }
        }
    }
    return problems;
}

export interface Unmapped {
    id: string;
    reason: string;
}

/**
 * Turn a parsed draft into the public shape (pure; the input is not changed): remove
 * top-level `unmapped` and every rule entry's `rationale`, and give each rule entry
 * without `checked` a placeholder one (against the file's source url, or the first
 * listing of the control's benchmark; date DRAFT_DATE). Problems with the draft-only
 * keys go to `problems`; everything else is left to the loader's validation.
 */
export function stripDraft(raw: unknown, file: string, problems: string[]): { data: unknown; unmapped: Unmapped[] } {
    const r = new Report(file, problems);
    if (!isObj(raw)) return { data: raw, unmapped: [] };
    const data: Obj = structuredClone(raw);
    const unmapped: Unmapped[] = [];
    if (data.unmapped !== undefined) {
        if (!Array.isArray(data.unmapped)) r.add('', '"unmapped" must be a list of {id, reason}');
        else {
            data.unmapped.forEach((u: unknown, i) => {
                const at = `unmapped[${i}]`;
                if (!isObj(u)) {
                    r.add(at, 'must be an object with id and reason');
                    return;
                }
                r.keys(u, ['id', 'reason'], at);
                const id = r.text(u, 'id', at);
                const reason = r.text(u, 'reason', at);
                if (id !== undefined && reason !== undefined) unmapped.push({ id, reason });
            });
        }
        delete data.unmapped;
    }

    const source = isObj(data.source) && isStr(data.source.url) ? data.source.url : undefined;
    const firstListing = new Map<string, string>();
    for (const b of Array.isArray(data.benchmarks) ? (data.benchmarks as unknown[]) : []) {
        if (!isObj(b) || !isStr(b.id) || !Array.isArray(b.listings)) continue;
        const first: unknown = b.listings[0];
        if (isObj(first) && isStr(first.url)) firstListing.set(b.id, first.url);
    }
    const controls: unknown[] = Array.isArray(data.controls) ? data.controls : [];
    controls.forEach((c, i) => {
        if (!isObj(c) || !Array.isArray(c.rules)) return;
        const against = isStr(c.benchmark) ? firstListing.get(c.benchmark) : source;
        (c.rules as unknown[]).forEach((m, j) => {
            if (!isObj(m)) return;
            if (m.rationale !== undefined && !isStr(m.rationale)) r.add(`controls[${i}] rules[${j}]`, '"rationale" must be a non-empty string');
            delete m.rationale;
            if (m.checked === undefined && against !== undefined) m.checked = { against, date: DRAFT_DATE };
        });
    });
    return { data, unmapped };
}

/**
 * Format check for a draft mapping file (plan 1C Tasks 4, 6, 8): `stripDraft`, then the
 * loader's validation of the public shape, then the `unmapped` list (known rule ids, no
 * duplicates, none also mapped). `vendorIds` defaults to this repository's vendors.yaml.
 * Throws FrameworkError listing every problem.
 */
export function checkDraft(path: string, activeRuleIds: ReadonlySet<string>, vendorIds?: ReadonlySet<string>): { framework: Framework; unmapped: Unmapped[] } {
    const problems: string[] = [];
    const file = basename(path);
    const vendorsFile = join(import.meta.dir, '..', '..', 'packages', 'rules-default', 'content', 'vendors.yaml');
    const known = knownFrom(activeRuleIds, vendorIds, vendorsFile, problems);
    const parsed = parseYaml(readFileSync(path, 'utf8'), file, problems);
    const { data, unmapped } = stripDraft(parsed, file, problems);
    const framework = parsed === undefined ? undefined : readFramework(data, file, known, problems);

    const r = new Report(file, problems);
    const mapped = new Set(framework?.controls.flatMap((c) => c.rules.map((m) => m.id)) ?? []);
    const seen = new Set<string>();
    for (const u of unmapped) {
        const at = `unmapped ${u.id}`;
        if (!activeRuleIds.has(u.id)) r.add(at, `${u.id} is not a rule in this repository`);
        if (seen.has(u.id)) r.add(at, `${u.id} is listed twice`);
        if (mapped.has(u.id)) r.add(at, `${u.id} is also mapped in this file`);
        seen.add(u.id);
    }
    if (problems.length > 0 || framework === undefined) throw new FrameworkError(problems.length > 0 ? problems : [`${file}: could not be read`]);
    return { framework, unmapped };
}
