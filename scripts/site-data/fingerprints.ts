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
//   statement or comment);
// - the source of the helpers those names import from other files, such as
//   @sentriflow/core helpers, by name and transitively: `import { a, b as c }`
//   is followed through `export { … } from` and `export * from` to the file
//   that defines the name (relative paths, and @sentriflow/core through the
//   `exports` map of packages/core/package.json), then through what that
//   definition names in its own file and imports in turn. Namespace imports
//   (`import * as`), `export * as`, default imports and local `export { x }`
//   lists are not followed; rules sources use no namespace import, and
//   `unfollowedImports` (tested) lists any other import on the way that does
//   not resolve to a definition;
// - the JSON rule definition for a JSON rule (its source is the definition),
//   and the helpers it names, followed the same way: `<namespace>.<name>`
//   (a vendor namespace of the JSON helper registry) from
//   @sentriflow/core/helpers/<namespace>, a bare `name(` call or `helper`
//   name from @sentriflow/core/helpers;
// - the findings of its failing example (line, level, message).
//
// Source text, not Function#toString: Bun's transpiled output can change with
// the Bun version, which would mark every rule stale for no content reason.

import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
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
const CORE = '@sentriflow/core';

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
const byKey = ([a]: [string, string], [b]: [string, string]): number => (a < b ? -1 : a > b ? 1 : 0);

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
    return { source, helpers: [...helpers.entries()].sort(byKey) };
}

/** What a module defines, imports and re-exports, read from its text. */
interface ModuleInfo {
    defs: Map<string, string>;
    /** Local name to [specifier, name exported there]; type-only imports are left out. */
    imports: Map<string, [string, string]>;
    /** In order: `export { a, b as c } from` (exported name to name there) and `export * from` (`'*'`). */
    reexports: Array<[string, Map<string, string> | '*']>;
    /** Specifiers of default imports, which are not followed. */
    defaultImports: string[];
}

const IMPORT_LIST = /^import\s+(type\s+)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/gm;
const REEXPORT = /^export\s+(?:(type\s+)?\{([^}]*)\}|(\*))\s*from\s*['"]([^'"]+)['"]/gm;
const DEFAULT_IMPORT = /^import\s+(?!type\s)[A-Za-z_$][\w$]*\s*(?:,[^;]*?)?from\s*['"]([^'"]+)['"]/gm;

/** `a, b as c, type T` to [[a, a], [b, c]]: [name there, name here]. */
function specifiers(list: string): Array<[string, string]> {
    const out: Array<[string, string]> = [];
    for (const raw of list.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '').split(',')) {
        const m = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(raw.trim());
        if (m?.[1] !== undefined) out.push([m[1], m[2] ?? m[1]]);
    }
    return out;
}

function parseModule(text: string): ModuleInfo {
    const imports = new Map<string, [string, string]>();
    for (const m of text.matchAll(IMPORT_LIST)) {
        const spec = m[3];
        if (m[1] !== undefined || m[2] === undefined || spec === undefined) continue;
        for (const [name, local] of specifiers(m[2])) imports.set(local, [spec, name]);
    }
    const reexports: ModuleInfo['reexports'] = [];
    for (const m of text.matchAll(REEXPORT)) {
        const spec = m[4];
        if (m[1] !== undefined || spec === undefined) continue;
        if (m[3] !== undefined) reexports.push([spec, '*']);
        else if (m[2] !== undefined) reexports.push([spec, new Map(specifiers(m[2]).map(([name, as]) => [as, name]))]);
    }
    const defaultImports = [...text.matchAll(DEFAULT_IMPORT)].flatMap((m) => (m[1] === undefined ? [] : [m[1]]));
    return { defs: topLevelDefinitions(text), imports, reexports, defaultImports };
}

const coreExports = new Map<string, Record<string, unknown>>();

/**
 * The .ts file an import specifier names: a relative one as `<spec>.ts` or
 * `<spec>/index.ts`, `@sentriflow/core[/<sub>]` through the `exports` map of
 * packages/core/package.json. Undefined for anything else (node:, npm, .json).
 */
export function resolveModule(fromFile: string, spec: string, root: string, exists: (path: string) => boolean = existsSync): string | undefined {
    if (spec.startsWith('.')) {
        const base = resolve(dirname(fromFile), spec);
        return [`${base}.ts`, join(base, 'index.ts')].find((p) => exists(p));
    }
    const sub = spec === CORE ? '.' : spec.startsWith(`${CORE}/`) ? `.${spec.slice(CORE.length)}` : undefined;
    if (sub === undefined) return undefined;
    let map = coreExports.get(root);
    if (map === undefined) {
        const pkg = join(root, 'packages/core/package.json');
        const parsed: unknown = existsSync(pkg) ? (JSON.parse(readFileSync(pkg, 'utf8')) as { exports?: unknown }).exports : undefined;
        map = typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
        coreExports.set(root, map);
    }
    const target = map[sub];
    if (typeof target !== 'string' || !target.endsWith('.ts')) return undefined;
    const path = join(root, 'packages/core', target);
    return exists(path) ? path : undefined;
}

/** `externalDefinitions` over one source tree, with modules and lookups memoised. */
function definitionsResolver(read: ReadSource, root: string, exists: (path: string) => boolean) {
    const modules = new Map<string, ModuleInfo>();
    const moduleOf = (file: string): ModuleInfo => {
        let m = modules.get(file);
        if (m === undefined) modules.set(file, (m = parseModule(read(file).replace(/\r\n/g, '\n'))));
        return m;
    };
    const found = new Map<string, [string, string] | undefined>();
    /** The file and name of the definition `file` exports as `name`; `visiting` stops export cycles. */
    const definitionOf = (file: string, name: string, visiting = new Set<string>()): [string, string] | undefined => {
        const key = `${file}#${name}`;
        const top = visiting.size === 0;
        if (top && found.has(key)) return found.get(key);
        if (visiting.has(key)) return undefined;
        visiting.add(key);
        const m = moduleOf(file);
        let at: [string, string] | undefined = m.defs.get(name)?.startsWith('export ') ? [file, name] : undefined;
        for (const [spec, names] of m.reexports) {
            if (at !== undefined) break;
            const there = names === '*' ? name : names.get(name);
            const target = there === undefined ? undefined : resolveModule(file, spec, root, exists);
            if (there !== undefined && target !== undefined) at = definitionOf(target, there, visiting);
        }
        if (top) found.set(key, at);
        return at;
    };
    const keyOf = (file: string, name: string): string => `${relative(root, file).split(sep).join('/')}#${name}`;
    /** The definitions `file` imports under these local names. */
    const importsOf = (file: string, ids: Iterable<string>): Array<[string, string]> => {
        const { imports } = moduleOf(file);
        const out: Array<[string, string]> = [];
        for (const id of ids) {
            const imported = imports.get(id);
            const target = imported && resolveModule(file, imported[0], root, exists);
            const at = imported && target ? definitionOf(target, imported[1]) : undefined;
            if (at) out.push(at);
        }
        return out;
    };
    /** These definitions, keyed `<repo-relative path>#<name>`, with what they name in their file and import, transitively. */
    const closure = (roots: Iterable<[string, string]>): Array<[string, string]> => {
        const out = new Map<string, string>();
        const add = (file: string, name: string): void => {
            const key = keyOf(file, name);
            const { defs } = moduleOf(file);
            const def = defs.get(name);
            if (def === undefined || out.has(key)) return;
            out.set(key, def);
            const ids = identifiers(def);
            for (const id of ids) if (id !== name && defs.has(id)) add(file, id);
            for (const at of importsOf(file, ids)) add(...at);
        };
        for (const [file, name] of roots) add(file, name);
        return [...out.entries()].sort(byKey);
    };
    return {
        /** What `fromFile` imports under these names, transitively. */
        imported: (fromFile: string, names: Iterable<string>): Array<[string, string]> => closure(importsOf(fromFile, names)),
        /** What these modules export under these names ([module file, name]), transitively. */
        exported: (entries: Iterable<[string, string]>): Array<[string, string]> =>
            closure([...entries].flatMap(([file, name]) => {
                const at = definitionOf(file, name);
                return at ? [at] : [];
            })),
        /**
         * Every import reachable from `files` (through the files that define what
         * they import) that the fingerprint cannot follow: a named import of a
         * local or @sentriflow/core module with no definition (a local
         * `export { x }`, say), or a default import of one. Namespace imports
         * are not followed and not listed. Empty when nothing is dropped.
         */
        unfollowed: (files: Iterable<string>): string[] => {
            const ours = (spec: string): boolean => (spec.startsWith('.') || spec === CORE || spec.startsWith(`${CORE}/`)) && !spec.endsWith('.json');
            const problems: string[] = [];
            const seen = new Set<string>();
            const queue = [...files];
            for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
                if (seen.has(file)) continue;
                seen.add(file);
                const m = moduleOf(file);
                const where = relative(root, file).split(sep).join('/');
                for (const spec of m.defaultImports) if (ours(spec)) problems.push(`${where}: default import from '${spec}'`);
                for (const [spec, name] of m.imports.values()) {
                    const target = resolveModule(file, spec, root, exists);
                    const at = target === undefined ? undefined : definitionOf(target, name);
                    if (at) queue.push(at[0]);
                    else if (ours(spec)) problems.push(`${where}: ${name} from '${spec}' has no definition`);
                }
            }
            return problems.sort();
        },
    };
}

/**
 * The helpers a JSON rule definition names, as [module specifier, name]:
 * `<namespace>.<name>` (in an expression or a `helper` check) from
 * `@sentriflow/core/helpers/<namespace>`, and a bare `name(` call or `helper`
 * name from `@sentriflow/core/helpers`, which the JSON helper registry exposes
 * at the top level.
 */
function jsonHelperReferences(json: JsonRule, namespaces: readonly string[]): Array<[string, string]> {
    const text = JSON.stringify(json);
    const out: Array<[string, string]> = [];
    const ns = new RegExp(`\\b(${namespaces.join('|')})\\.([A-Za-z_$][\\w$]*)`, 'g');
    for (const m of text.matchAll(ns)) if (m[1] !== undefined && m[2] !== undefined) out.push([`${CORE}/helpers/${m[1]}`, m[2]]);
    for (const m of text.matchAll(/"helper":"([A-Za-z_$][\w$]*)"|(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
        const name = m[1] ?? m[2];
        if (name !== undefined) out.push([`${CORE}/helpers`, name]);
    }
    return out;
}

/**
 * For each of `names` that `fromFile` imports, the top-level definition in the
 * file that defines it (through `export { } from` and `export * from`), keyed
 * `<repo-relative path>#<name>`; then the same-file definitions it names and
 * the names that file imports, transitively. Sorted by key; CRLF read as LF.
 */
export function externalDefinitions(
    fromFile: string,
    names: Iterable<string>,
    read: ReadSource,
    root: string,
    exists: (path: string) => boolean = existsSync,
): Array<[string, string]> {
    return definitionsResolver(read, root, exists).imported(fromFile, names);
}

/**
 * The imports reachable from `files` that the fingerprint cannot follow: a
 * named import of a local or @sentriflow/core module that resolves to no
 * definition, or a default import of one. Namespace imports are not listed.
 */
export function unfollowedImports(
    files: Iterable<string>,
    read: ReadSource,
    root: string,
    exists: (path: string) => boolean = existsSync,
): string[] {
    return definitionsResolver(read, root, exists).unfollowed(files);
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
    const resolver = definitionsResolver(read, engine.root, existsSync);
    const namespaces = engine.core.VENDOR_NAMESPACES;

    const out: Record<string, string> = {};
    for (const rule of [...engine.rules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
        const c = content.rules.get(rule.id);
        if (c?.checks === undefined && c?.why === undefined) continue;
        const json = jsonRules.get(rule.id) ?? null;
        let parts: ReturnType<typeof ruleSourceParts>;
        let external: Array<[string, string]> = [];
        for (const f of files) {
            parts = ruleSourceParts(f.text, rule.id);
            if (!parts) continue;
            const names = new Set([parts.source, ...parts.helpers.map(([, def]) => def)].flatMap((text) => [...identifiers(text)]));
            external = resolver.imported(f.path, names);
            break;
        }
        if (!parts && json !== null) {
            const modules = jsonHelperReferences(json, namespaces).flatMap(([spec, name]): Array<[string, string]> => {
                const file = resolveModule(engine.root, spec, engine.root);
                return file === undefined ? [] : [[file, name]];
            });
            external = resolver.exported(modules);
        }
        if (!parts && json === null) throw new SiteDataError(`Rule ${rule.id} is not declared in a .ts file under ${RULES_SRC}`);
        const example = engine.examples[rule.id];
        const findings = example
            ? engine
                  .runExample(rule, example.vendor, example.fail)
                  .filter((r) => !r.passed)
                  .map((r) => ({ line: r.loc ? r.loc.startLine + 1 : 0, level: r.level, message: r.message }))
            : [];
        const input = JSON.stringify({ source: parts?.source ?? null, helpers: parts?.helpers ?? [], external, json, findings });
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
