// Loader for the website content files: per-rule YAML under
// `content/rules/`, `vendors.yaml` and `removed-rules.yaml`. Hand-written type
// guards, no schema dependency. Every problem names the file it came from.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface Source {
    title: string;
    url: string;
}

export interface RuleContent {
    title?: string;
    checks?: string;
    why?: string;
    sources: Source[];
    checked?: { against: string; date: string };
    topic?: string;
    /** Plain text shown as a warning near the top of the rule page, e.g. a rule that never fires. */
    knownIssue?: string;
    remediation?: string;
}

export interface VendorContent {
    id: string;
    name: string;
    shortName: string;
    tier: 'tier1' | 'experimental';
    exportCommands: string[];
    knownGaps: string[];
    guides: Source[];
}

export interface RemovedRule {
    id: string;
    title: string;
    vendor: string;
    removedIn: string;
    reason: string;
    replacedBy?: string;
}

export interface Content {
    rules: Map<string, RuleContent>;
    vendors: VendorContent[];
    removed: RemovedRule[];
}

export class ContentError extends Error {
    readonly problems: string[];
    constructor(problems: string[]) {
        super(`Invalid content files:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
        this.name = 'ContentError';
        this.problems = problems;
    }
}

const MAX_TITLE = 90;
const KEBAB = /^[a-z0-9]+(-[a-z0-9]+)*$/;
export const DATE = /^\d{4}-\d{2}-\d{2}$/;

export type Obj = Record<string, unknown>;

export const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
export const isStr = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/** `Bun.YAML.parse` reads a file of only comments as null; that is empty content. */
export function parseYaml(text: string, file: string, problems: string[]): unknown {
    try {
        return Bun.YAML.parse(text);
    } catch (e) {
        problems.push(`${file}: not valid YAML (${e instanceof Error ? e.message : String(e)})`);
        return undefined;
    }
}

function unknownKeys(obj: Obj, allowed: readonly string[], file: string, where: string, problems: string[]): void {
    for (const key of Object.keys(obj)) {
        if (!allowed.includes(key)) problems.push(`${file}: unknown key "${where}${key}"`);
    }
}

/** A string field that must be present, or absent when optional. */
function str(obj: Obj, key: string, file: string, where: string, problems: string[], required: boolean): string | undefined {
    const v = obj[key];
    if (v === undefined) {
        if (required) problems.push(`${file}: "${where}${key}" is required`);
        return undefined;
    }
    if (!isStr(v)) {
        problems.push(`${file}: "${where}${key}" must be a non-empty string`);
        return undefined;
    }
    return v;
}

function strList(obj: Obj, key: string, file: string, problems: string[]): string[] {
    const v = obj[key];
    if (!Array.isArray(v) || !v.every(isStr)) {
        problems.push(`${file}: "${key}" must be a list of non-empty strings`);
        return [];
    }
    return v as string[];
}

function sourceList(v: unknown, key: string, file: string, problems: string[]): Source[] {
    if (v === undefined) return [];
    if (!Array.isArray(v)) {
        problems.push(`${file}: "${key}" must be a list`);
        return [];
    }
    const out: Source[] = [];
    v.forEach((item, i) => {
        const where = `${key}[${i}].`;
        if (!isObj(item)) {
            problems.push(`${file}: "${key}[${i}]" must be an object with title and url`);
            return;
        }
        unknownKeys(item, ['title', 'url'], file, where, problems);
        const title = str(item, 'title', file, where, problems, true);
        const url = str(item, 'url', file, where, problems, true);
        if (url !== undefined && !url.startsWith('https://')) {
            problems.push(`${file}: "${where}url" must start with https:// (got ${url})`);
        }
        if (title !== undefined && url !== undefined) out.push({ title, url });
    });
    return out;
}

function checkTitle(title: string, file: string, where: string, problems: string[]): void {
    if (title.length > MAX_TITLE) problems.push(`${file}: "${where}title" is ${title.length} characters; the limit is ${MAX_TITLE}`);
    if (title.endsWith('.')) problems.push(`${file}: "${where}title" must not end with a full stop`);
}

function readRule(raw: unknown, file: string, problems: string[]): RuleContent {
    const data = raw === null || raw === undefined ? {} : raw;
    const rule: RuleContent = { sources: [] };
    if (!isObj(data)) {
        problems.push(`${file}: must be a mapping`);
        return rule;
    }
    unknownKeys(data, ['title', 'checks', 'why', 'sources', 'checked', 'topic', 'knownIssue', 'remediation'], file, '', problems);

    const title = str(data, 'title', file, '', problems, false);
    if (title !== undefined) {
        checkTitle(title, file, '', problems);
        rule.title = title;
    }
    const checks = str(data, 'checks', file, '', problems, false);
    if (checks !== undefined) rule.checks = checks;
    const why = str(data, 'why', file, '', problems, false);
    if (why !== undefined) rule.why = why;
    rule.sources = sourceList(data.sources, 'sources', file, problems);
    if (why !== undefined && rule.sources.length === 0) {
        problems.push(`${file}: "why" needs at least one entry in "sources"`);
    }

    const remediation = str(data, 'remediation', file, '', problems, false);
    if (remediation !== undefined) rule.remediation = remediation;

    const knownIssue = str(data, 'knownIssue', file, '', problems, false);
    if (knownIssue !== undefined) rule.knownIssue = knownIssue.trim();

    const topic = str(data, 'topic', file, '', problems, false);
    if (topic !== undefined) {
        if (!KEBAB.test(topic)) problems.push(`${file}: "topic" must be kebab-case (got ${topic})`);
        rule.topic = topic;
    }

    if (data.checked !== undefined) {
        const c = data.checked;
        if (!isObj(c)) {
            problems.push(`${file}: "checked" must be an object with against and date`);
        } else {
            unknownKeys(c, ['against', 'date'], file, 'checked.', problems);
            const against = str(c, 'against', file, 'checked.', problems, true);
            // YAML reads an unquoted 2026-12-01 as a date; keep the text form.
            const rawDate: unknown = c.date;
            const date = rawDate instanceof Date ? rawDate.toISOString().slice(0, 10) : rawDate;
            if (typeof date !== 'string' || !DATE.test(date)) {
                problems.push(`${file}: "checked.date" must be YYYY-MM-DD`);
            } else if (against !== undefined) {
                if (!rule.sources.some((s) => s.url === against)) {
                    problems.push(`${file}: "checked.against" must be one of the "sources" urls (got ${against})`);
                }
                rule.checked = { against, date };
            }
        }
    }
    return rule;
}

function readVendors(raw: unknown, file: string, problems: string[]): VendorContent[] {
    if (!Array.isArray(raw)) {
        problems.push(`${file}: must be a list`);
        return [];
    }
    const out: VendorContent[] = [];
    raw.forEach((item, i) => {
        const where = `[${i}].`;
        if (!isObj(item)) {
            problems.push(`${file}: entry ${i} must be an object`);
            return;
        }
        unknownKeys(item, ['id', 'name', 'shortName', 'tier', 'exportCommands', 'knownGaps', 'guides'], file, where, problems);
        const id = str(item, 'id', file, where, problems, true);
        const name = str(item, 'name', file, where, problems, true);
        const shortName = str(item, 'shortName', file, where, problems, true);
        const tier = item.tier;
        if (tier !== 'tier1' && tier !== 'experimental') problems.push(`${file}: "${where}tier" must be tier1 or experimental`);
        const exportCommands = strList(item, 'exportCommands', file, problems);
        const knownGaps = strList(item, 'knownGaps', file, problems);
        const guides = sourceList(item.guides ?? [], `${where}guides`, file, problems);
        if (id && name && shortName && (tier === 'tier1' || tier === 'experimental')) {
            out.push({ id, name, shortName, tier, exportCommands, knownGaps, guides });
        }
    });
    return out;
}

function readRemoved(raw: unknown, file: string, problems: string[]): RemovedRule[] {
    if (!Array.isArray(raw)) {
        problems.push(`${file}: must be a list`);
        return [];
    }
    const out: RemovedRule[] = [];
    raw.forEach((item, i) => {
        const where = `[${i}].`;
        if (!isObj(item)) {
            problems.push(`${file}: entry ${i} must be an object`);
            return;
        }
        unknownKeys(item, ['id', 'title', 'vendor', 'removedIn', 'reason', 'replacedBy'], file, where, problems);
        const id = str(item, 'id', file, where, problems, true);
        const title = str(item, 'title', file, where, problems, true);
        const vendor = str(item, 'vendor', file, where, problems, true);
        const removedIn = str(item, 'removedIn', file, where, problems, true);
        const reason = str(item, 'reason', file, where, problems, true);
        const replacedBy = str(item, 'replacedBy', file, where, problems, false);
        if (title !== undefined) checkTitle(title, file, where, problems);
        if (id && title && vendor && removedIn && reason) {
            out.push(replacedBy === undefined ? { id, title, vendor, removedIn, reason } : { id, title, vendor, removedIn, reason, replacedBy });
        }
    });
    return out;
}

/** Read and validate every content file under `contentDir`. Throws ContentError listing every problem. */
export function loadContent(contentDir: string): Content {
    const problems: string[] = [];
    const rules = new Map<string, RuleContent>();

    const rulesDir = join(contentDir, 'rules');
    if (existsSync(rulesDir)) {
        for (const name of readdirSync(rulesDir).filter((f) => f.endsWith('.yaml')).sort()) {
            const file = `rules/${name}`;
            const parsed = parseYaml(readFileSync(join(rulesDir, name), 'utf8'), file, problems);
            if (parsed === undefined && problems.some((p) => p.startsWith(`${file}:`))) continue;
            rules.set(name.replace(/\.yaml$/, ''), readRule(parsed, file, problems));
        }
    }

    const listFile = (name: string): unknown => {
        const path = join(contentDir, name);
        if (!existsSync(path)) {
            problems.push(`${name}: file is missing`);
            return undefined;
        }
        const parsed = parseYaml(readFileSync(path, 'utf8'), name, problems);
        return parsed === null ? [] : parsed;
    };
    const vendorsRaw = listFile('vendors.yaml');
    const removedRaw = listFile('removed-rules.yaml');
    const vendors = vendorsRaw === undefined ? [] : readVendors(vendorsRaw, 'vendors.yaml', problems);
    const removed = removedRaw === undefined ? [] : readRemoved(removedRaw, 'removed-rules.yaml', problems);

    if (problems.length > 0) throw new ContentError(problems);
    return { rules, vendors, removed };
}
