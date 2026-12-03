// Rule records for the website (gecko#60): one SiteRule per engine rule,
// joining the rule's own metadata, the hand-written content, a run of its
// failing example, corpus prevalence and release history. The active rule list
// is `engine.rules` and nothing else; content for an unknown id is ignored.

import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import type { IRule, JsonRule } from '@sentriflow/core';
import type { Content, RuleContent, Source } from './content';
import type { CorpusSummary } from '../corpus/summary';
import type { RuleHistory } from './history';
import { SiteDataError } from './engine';
import type { Engine, ExampleFinding, Level, SiteRule } from './types';

const RULES_SRC = 'packages/rules-default/src';
const CONTENT_RULES = 'packages/rules-default/content/rules';
const SAME_CATEGORY_LIMIT = 6;
const ID_LINE = /\bid:\s*['"`]([^'"`]+)['"`]|"id":\s*"([^"]+)"/;

function sourceFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) out.push(...sourceFiles(path));
        else if (entry.name.endsWith('.ts') || entry.name.endsWith('.json')) out.push(path);
    }
    return out.sort();
}

/** Repo-relative file and 1-based line where each rule id is declared (first declaration wins). */
function locateIds(root: string): Map<string, { path: string; line: number }> {
    const found = new Map<string, { path: string; line: number }>();
    for (const file of sourceFiles(join(root, RULES_SRC))) {
        const path = relative(root, file).split('\\').join('/');
        readFileSync(file, 'utf8')
            .split(/\r?\n/)
            .forEach((text, i) => {
                const m = ID_LINE.exec(text);
                const id = m?.[1] ?? m?.[2];
                if (id !== undefined && !found.has(id)) found.set(id, { path, line: i + 1 });
            });
    }
    return found;
}

/** Latest commit date per content file, from one `git log` pass. Empty when git has no answer. */
function contentDates(root: string): Map<string, string> {
    const r = Bun.spawnSync(['git', '-C', root, 'log', '--format=%cs', '--name-only', '--', CONTENT_RULES], { stdout: 'pipe', stderr: 'pipe' });
    const dates = new Map<string, string>();
    if (r.exitCode !== 0) return dates;
    let date = '';
    for (const line of r.stdout.toString().split('\n')) {
        const text = line.trim();
        if (text === '') continue;
        if (/^\d{4}-\d{2}-\d{2}$/.test(text)) date = text;
        else if (!dates.has(text)) dates.set(text, date);
    }
    return dates;
}

/** The later of two YYYY-MM-DD dates; the release date when the content has none. A page changes with a release too. */
function laterDate(content: string | undefined, release: string): string {
    return content !== undefined && content > release ? content : release;
}

function jsonFailureMessages(engine: Engine): Map<string, string> {
    const out = new Map<string, string>();
    for (const file of engine.jsonRuleFiles) {
        for (const r of file.rules as JsonRule[]) {
            if (r.failureMessage !== undefined) out.set(r.id, r.failureMessage);
        }
    }
    return out;
}

function categoryOf(rule: IRule): string {
    const c = Array.isArray(rule.category) ? rule.category[0] : rule.category;
    return c && c.trim() !== '' ? c : 'Uncategorized';
}

/** The examples module's vendor keys, as site vendor ids (vendors.yaml). */
const EXAMPLE_VENDOR_IDS: Readonly<Record<string, string>> = {
    cisco: 'cisco-ios',
    nxos: 'cisco-nxos',
    junos: 'juniper-junos',
    fortinet: 'fortinet-fortigate',
    arista: 'arista-eos',
    mikrotik: 'mikrotik-routeros',
    paloalto: 'paloalto-panos',
    vyos: 'vyos',
    huawei: 'huawei-vrp',
    cumulus: 'cumulus-linux',
    aoscx: 'aruba-aoscx',
    aosswitch: 'aruba-aosswitch',
    arubawlc: 'aruba-wlc',
    nokia: 'nokia-sros',
    exos: 'extreme-exos',
    voss: 'extreme-voss',
};

/**
 * Runs the rule's failing example. The example must be written for one of the
 * rule's own platforms (`ruleVendors`), so `sentriflow -v <that platform>` on
 * the example prints the findings the page shows.
 */
function examplePart(engine: Engine, rule: IRule, ruleVendors: readonly string[]): { examples?: SiteRule['examples']; levels: Level[]; messages: string[]; masks: boolean } {
    const example = engine.examples[rule.id];
    if (!example) return { levels: [], messages: [], masks: false };
    const vendor = EXAMPLE_VENDOR_IDS[example.vendor];
    if (vendor === undefined) {
        throw new SiteDataError(`Rule ${rule.id}: example vendor "${example.vendor}" is not a site vendor`);
    }
    if (!ruleVendors.includes(vendor)) {
        throw new SiteDataError(`Rule ${rule.id}: example vendor "${example.vendor}" (${vendor}) is not one of the rule's platforms (${ruleVendors.join(', ')})`);
    }
    const results = engine.runExample(rule, example.vendor, example.fail).filter((r) => !r.passed);
    const findings: ExampleFinding[] = results.map((r) => ({ line: r.loc ? r.loc.startLine + 1 : 0, level: r.level, message: r.message }));
    const levels = [...new Set(findings.map((f) => f.level))];
    const messages = [...new Set(findings.map((f) => f.message))];
    const masks = messages.some((m) => m.includes(engine.core.SECRET_MASK));
    return { examples: { vendor, fail: { text: example.fail, findings }, pass: { text: example.pass } }, levels, messages, masks };
}

/** `contentRepo` is the git repo the content files are read from (the engine root unless given). */
export function buildRules(
    engine: Engine,
    content: Content,
    corpus: CorpusSummary,
    history: RuleHistory,
    releaseDate: string,
    contentRepo: string = engine.root,
): SiteRule[] {
    const where = locateIds(engine.root);
    const dates = contentDates(contentRepo);
    const jsonMessages = jsonFailureMessages(engine);
    const vendorIds = content.vendors.map((v) => v.id);

    const records: SiteRule[] = engine.rules.map((rule) => {
        const loc = where.get(rule.id);
        if (!loc) throw new SiteDataError(`Rule ${rule.id} is not declared under ${RULES_SRC}`);
        const c: RuleContent | undefined = content.rules.get(rule.id);
        const ruleVendors = vendorIds.filter((v) => engine.core.ruleAppliesToVendor(rule, v));
        const ran = examplePart(engine, rule, ruleVendors);

        const level = rule.metadata.level;
        const levels = [level, ...ran.levels.filter((l) => l !== level)];

        const sources: Source[] = c?.sources ?? [];
        let checked: SiteRule['checked'];
        if (c?.checked) {
            const against = sources.find((s) => s.url === c.checked?.against);
            if (against) checked = { against, date: c.checked.date };
        }
        const why = checked ? c?.why : undefined;

        const failureMessage = jsonMessages.get(rule.id);
        const messages = failureMessage !== undefined ? [failureMessage] : ran.messages;

        const completeness = { title: c?.title !== undefined, why: why !== undefined, examples: ran.examples !== undefined };

        const record: SiteRule = {
            id: rule.id,
            vendors: ruleVendors,
            level,
            levels,
            category: categoryOf(rule),
            cwe: rule.metadata.security?.cwe ?? [],
            remediation: rule.metadata.remediation ?? '',
            sources,
            messages,
            masksSecrets: ran.masks,
            prevalence: corpus.rules[rule.id] ?? {},
            source: loc,
            lastModified: laterDate(dates.get(`${CONTENT_RULES}/${rule.id}.yaml`), releaseDate),
            completeness,
            indexable: completeness.title && completeness.why && completeness.examples,
            sameCheck: [],
            sameCategory: [],
            frameworks: [],
        };
        if (c?.title !== undefined) record.title = c.title;
        if (rule.metadata.description !== undefined) record.description = rule.metadata.description;
        if (c?.checks !== undefined) record.checks = c.checks;
        if (why !== undefined) record.why = why;
        if (checked) record.checked = checked;
        if (c?.topic !== undefined) record.topic = c.topic;
        if (c?.knownIssue !== undefined) record.knownIssue = c.knownIssue;
        if (ran.examples) record.examples = ran.examples;
        const since = history.firstRelease.get(rule.id);
        if (since !== undefined) record.since = since;
        return record;
    });

    const sorted = [...records].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const byTopic = new Map<string, SiteRule[]>();
    const byCategory = new Map<string, SiteRule[]>();
    for (const r of sorted) {
        if (r.topic !== undefined) byTopic.set(r.topic, [...(byTopic.get(r.topic) ?? []), r]);
        byCategory.set(r.category, [...(byCategory.get(r.category) ?? []), r]);
    }
    for (const r of records) {
        // The same check on other platforms: same topic, and the other rule reaches
        // at least one platform this rule does not (a vendor outside r.vendors).
        if (r.topic !== undefined) {
            r.sameCheck = (byTopic.get(r.topic) ?? [])
                .filter((o) => o.id !== r.id && o.vendors.some((v) => !r.vendors.includes(v)))
                .map((o) => o.id);
        }
        r.sameCategory = (byCategory.get(r.category) ?? [])
            .filter((o) => o.id !== r.id && o.vendors.some((v) => r.vendors.includes(v)))
            .slice(0, SAME_CATEGORY_LIMIT)
            .map((o) => o.id);
    }
    return records;
}
