// Content fingerprints (gecko#60): guard the hand-written `checks` and `why`
// of a rule page against the engine moving under them.
//
//   bun scripts/site-data/fingerprints.ts           # check; exits 1 when stale
//   bun scripts/site-data/fingerprints.ts --write   # record the current hashes
//
// For every rule whose content file has `checks` or `why`, the fingerprint is
// the sha256 of:
//
// - the rule object's source text in packages/rules-default/src (from the
//   `{` that encloses `id: '<ID>'` to its matching `}`), CRLF read as LF;
// - the source of the module-level functions and constants of the same file
//   that the rule names, and those they name in turn (a top-level statement
//   runs from its column-0 line to the next column-0 line that starts a new
//   statement or comment). Helpers imported from other files, such as
//   @sentriflow/core helpers, are not hashed: a change there shows only when
//   it changes the example findings;
// - the JSON rule definition for a JSON rule (its source is the definition);
// - the findings of its failing example (line, level, message).
//
// Source text, not Function#toString: Bun's transpiled output can change with
// the Bun version, which would mark every rule stale for no content reason.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { JsonRule } from '@sentriflow/core';
import { loadContent } from './content';
import type { Content } from './content';
import { loadEngine, SiteDataError } from './engine';
import type { Engine } from './types';

export const FINGERPRINTS_FILE = 'packages/rules-default/content/fingerprints.json';
const RULES_SRC = 'packages/rules-default/src';
const WRITE = 'bun scripts/site-data/fingerprints.ts --write';
const REPO = resolve(import.meta.dir, '../..');

/** Reads a file as text. Injectable so tests can change or re-encode the source. */
export type ReadSource = (path: string) => string;
const readSource: ReadSource = (path) => readFileSync(path, 'utf8');

/** A `/` after one of these words opens a regex literal (`return /x/.test(s)`). */
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'yield', 'await']);
const OPEN: Record<string, string> = { '{': '}', '(': ')', '[': ']' };
/** A `/` after one of these (or at the start) opens a regex literal, not a division. */
const BEFORE_REGEX = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);

/**
 * Walks the code characters of `text` from `from`, calling `visit` with each
 * one and its offset; strings, template text, comments and regex literals are
 * skipped (a `${}` inside a template is code). Stops when `visit` returns true
 * and returns that offset, else -1.
 */
function walkCode(text: string, from: number, visit: (c: string, i: number) => boolean): number {
    let i = from;
    let prev = '';
    let lastWord = '';
    // Template literals with `${`: the brace depth at which each one resumes.
    const templates: number[] = [];
    let depth = 0;
    const skipTemplate = (): void => {
        // i is just inside a template; stop after its closing backtick or at a `${`.
        while (i < text.length) {
            const t = text[i];
            if (t === '\\') i += 2;
            else if (t === '`') {
                i++;
                return;
            } else if (t === '$' && text[i + 1] === '{') {
                templates.push(depth);
                depth++;
                i += 2;
                return;
            } else i++;
        }
    };
    while (i < text.length) {
        const c = text[i] as string;
        const next = text[i + 1] ?? '';
        if (c === '/' && next === '/') {
            const nl = text.indexOf('\n', i);
            i = nl < 0 ? text.length : nl;
            continue;
        }
        if (c === '/' && next === '*') {
            const close = text.indexOf('*/', i + 2);
            i = close < 0 ? text.length : close + 2;
            continue;
        }
        if (c === "'" || c === '"') {
            i++;
            while (i < text.length && text[i] !== c) i += text[i] === '\\' ? 2 : 1;
            i++;
            prev = c;
            continue;
        }
        if (c === '`') {
            i++;
            skipTemplate();
            prev = '`';
            continue;
        }
        if (c === '/' && (BEFORE_REGEX.has(prev) || (prev === 'w' && REGEX_KEYWORDS.has(lastWord)))) {
            i++;
            let inClass = false;
            while (i < text.length && (inClass || text[i] !== '/')) {
                if (text[i] === '\\') i++;
                else if (text[i] === '[') inClass = true;
                else if (text[i] === ']') inClass = false;
                i++;
            }
            i++;
            while (/[a-z]/i.test(text[i] ?? '')) i++;
            prev = 'r';
            continue;
        }
        if (c === '}' && templates.length > 0 && templates[templates.length - 1] === depth - 1) {
            // The end of a `${}`: back into the template text.
            templates.pop();
            depth--;
            i++;
            skipTemplate();
            prev = '`';
            continue;
        }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        if (visit(c, i)) return i;
        if (/[\w$]/.test(c)) {
            lastWord = prev === 'w' && /[\w$]/.test(text[i - 1] ?? '') ? lastWord + c : c;
            prev = 'w';
        } else if (!/\s/.test(c)) prev = c;
        i++;
    }
    return -1;
}

/**
 * Offset just after the `}` that closes the `{` at `start`. Strings, template
 * text, comments and regex literals are skipped, so a brace in a message or a
 * pattern does not count.
 */
export function matchBrace(text: string, start: number): number {
    if (text[start] !== '{') throw new SiteDataError(`matchBrace: no "{" at offset ${start}`);
    const stack: string[] = [];
    const at = walkCode(text, start, (c) => {
        if (OPEN[c] !== undefined) stack.push(OPEN[c] as string);
        else if (c === '}' || c === ')' || c === ']') {
            if (stack.pop() !== c) throw new SiteDataError(`matchBrace: unbalanced "${c}"`);
            return stack.length === 0;
        }
        return false;
    });
    if (at < 0) throw new SiteDataError(`matchBrace: no closing "}" for offset ${start}`);
    return at + 1;
}

/** Offset of the `{` that encloses `offset` (the rule object around its `id:`), from one pass over the code. */
function enclosingBrace(text: string, offset: number): number {
    const open: number[] = [];
    walkCode(text, 0, (c, i) => {
        if (i >= offset) return true;
        if (c === '{') open.push(i);
        else if (c === '}') open.pop();
        return false;
    });
    const at = open[open.length - 1];
    if (at === undefined) throw new SiteDataError(`no object encloses offset ${offset}`);
    return at;
}

const TOP_LEVEL_DEF = /^(?:export\s+)?(?:const|let|var|function\*?|async\s+function\*?|class)\s+([A-Za-z_$][\w$]*)/;
/** A column-0 line that starts a new statement or comment (not a closing `}`, `)` or `]`). */
const STATEMENT_START = /^[A-Za-z_$/@'"`]/;

/** Module-level definitions: name to source text (from its line to the next statement start). */
function topLevelDefinitions(text: string): Map<string, string> {
    const lines = text.split('\n');
    const defs = new Map<string, string>();
    for (let i = 0; i < lines.length; i++) {
        const name = TOP_LEVEL_DEF.exec(lines[i] ?? '')?.[1];
        if (name === undefined) continue;
        let j = i + 1;
        while (j < lines.length && !STATEMENT_START.test(lines[j] ?? '')) j++;
        defs.set(name, lines.slice(i, j).join('\n').trimEnd());
    }
    return defs;
}

const identifiers = (source: string): Set<string> => new Set(source.match(/[A-Za-z_$][\w$]*/g) ?? []);

/**
 * The source of the rule object with this id in `text` (one rules source
 * file), and of the same file's module-level helpers it names, transitively,
 * sorted by name. CRLF is read as LF. Undefined when the id is not declared.
 */
export function ruleSourceParts(fileText: string, id: string): { source: string; helpers: Array<[string, string]> } | undefined {
    const text = fileText.replace(/\r\n/g, '\n');
    const m = new RegExp(`\\bid:\\s*['"\`]${id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`).exec(text);
    if (!m) return undefined;
    const open = enclosingBrace(text, m.index);
    const source = text.slice(open, matchBrace(text, open));

    const defs = topLevelDefinitions(text);
    // The rule's own declaration (export const X: IRule = {) is not a helper.
    const lineStart = text.lastIndexOf('\n', open) + 1;
    const own = TOP_LEVEL_DEF.exec(text.slice(lineStart, open))?.[1];
    const helpers = new Map<string, string>();
    const queue = [...identifiers(source)];
    while (queue.length > 0) {
        const name = queue.pop() as string;
        if (name === own || helpers.has(name)) continue;
        const def = defs.get(name);
        if (def === undefined) continue;
        helpers.set(name, def);
        queue.push(...identifiers(def));
    }
    return { source, helpers: [...helpers.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)) };
}

function sourceFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) out.push(...sourceFiles(path));
        else if (entry.name.endsWith('.ts')) out.push(path);
    }
    return out.sort();
}

/** Fingerprint per rule id whose content has `checks` or `why`, sorted by id. */
export function computeFingerprints(engine: Engine, content: Content, read: ReadSource = readSource): Record<string, string> {
    const jsonRules = new Map<string, JsonRule>();
    for (const file of engine.jsonRuleFiles) for (const r of file.rules as JsonRule[]) jsonRules.set(r.id, r);
    const files = sourceFiles(join(engine.root, RULES_SRC)).map((path) => ({ path, text: read(path) }));

    const out: Record<string, string> = {};
    for (const rule of [...engine.rules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
        const c = content.rules.get(rule.id);
        if (c?.checks === undefined && c?.why === undefined) continue;
        const json = jsonRules.get(rule.id) ?? null;
        let parts: ReturnType<typeof ruleSourceParts>;
        for (const f of files) {
            parts = ruleSourceParts(f.text, rule.id);
            if (parts) break;
        }
        if (!parts && json === null) throw new SiteDataError(`Rule ${rule.id} is not declared in a .ts file under ${RULES_SRC}`);
        const example = engine.examples[rule.id];
        const findings = example
            ? engine
                  .runExample(rule, example.vendor, example.fail)
                  .filter((r) => !r.passed)
                  .map((r) => ({ line: r.loc ? r.loc.startLine + 1 : 0, level: r.level, message: r.message }))
            : [];
        const input = JSON.stringify({ source: parts?.source ?? null, helpers: parts?.helpers ?? [], json, findings });
        out[rule.id] = new Bun.CryptoHasher('sha256').update(input).digest('hex');
    }
    return out;
}

/** One message per difference between the committed and the current fingerprints; empty when they agree. */
export function compareFingerprints(committed: Record<string, string>, current: Record<string, string>): string[] {
    const problems: string[] = [];
    for (const [id, hash] of Object.entries(current)) {
        const was = committed[id];
        if (was === undefined) problems.push(`content for ${id} has no fingerprint (${WRITE})`);
        else if (was !== hash) problems.push(`content for ${id} may be stale: re-read checks/why against the code, then update the fingerprint (${WRITE})`);
    }
    for (const id of Object.keys(committed)) {
        if (!(id in current)) problems.push(`fingerprint for ${id} has no rule with checks or why: remove it (${WRITE})`);
    }
    return problems;
}

async function main(): Promise<void> {
    const { values } = parseArgs({ options: { write: { type: 'boolean' } } });
    const engine = await loadEngine(REPO);
    const content = loadContent(join(REPO, 'packages/rules-default/content'));
    const current = computeFingerprints(engine, content);
    const file = join(REPO, FINGERPRINTS_FILE);
    if (values.write) {
        writeFileSync(file, `${JSON.stringify(current, null, 2)}\n`);
        console.log(`fingerprints: ${Object.keys(current).length} rules -> ${FINGERPRINTS_FILE}`);
        return;
    }
    const committed = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
    const problems = compareFingerprints(committed, current);
    for (const p of problems) console.error(p);
    if (problems.length > 0) process.exit(1);
    console.log(`fingerprints: ${Object.keys(current).length} rules match`);
}

if (import.meta.main) {
    main().catch((e: unknown) => {
        console.error(`fingerprints: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(1);
    });
}
