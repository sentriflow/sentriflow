// Content fingerprints: guard the hand-written `checks` and `why`
// of a rule page against the engine moving under them.
//
//   bun scripts/site-data/fingerprints.ts                       # check; exits 1 when a page needs a re-read
//   bun scripts/site-data/fingerprints.ts --write               # record new and moved entries, keep stale ones
//   bun scripts/site-data/fingerprints.ts --write --reread A,B  # also record A and B, after re-reading their pages
//   bun scripts/site-data/fingerprints.ts --evidence            # list the rules with no finding to compare
//   bun scripts/site-data/fingerprints.ts --since <git ref>     # moved, cleared list against the file at that ref
//
// For every rule whose content file has `checks` or `why`, the fingerprint
// holds two sha256 hashes. `source` is the hash of:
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
//   name from @sentriflow/core/helpers.
//
// `behaviour` is the hash of the rule's results on its own examples and on its
// vendors' test configurations (`loadEvidence`, `behaviourDigest`).
//
// The source hash is the trigger: when it moves and the behaviour hash does
// not, the page clears without a re-read (`--write` records it). Both the
// check and `--write` print these rules as the "moved, cleared" list: a
// behaviour change that no example or test configuration exercises clears
// silently, so a release reviews that list against its CHANGELOG. When the
// behaviour hash moves, the page is stale whatever the source: re-read it and
// record it with `--reread`. A rule with no finding to compare (no example and
// no finding on its vendors' test configurations) does not clear: a moved
// source makes its page stale too.
//
// Source text, not Function#toString: Bun's transpiled output can change with
// the Bun version, which would mark every rule stale for no content reason.

import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';
import type { ConfigNode, IRule, JsonRule, RuleResult } from '@sentriflow/core';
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

/** A rule page's fingerprint: what its code is, and what it does. */
export interface Fingerprint {
    /** sha256 of the rule's source text, its helpers and its JSON definition. */
    source: string;
    /** sha256 of its results on its own examples and on its vendors' test configurations. */
    behaviour: string;
}

/** What a rule reports on its own examples and on its vendors' test configurations. */
export interface Evidence {
    examples: (rule: IRule) => Array<{ name: 'fail' | 'pass'; results: RuleResult[] }>;
    configurations: (rule: IRule) => Array<{ path: string; results: RuleResult[] }>;
}

/** The trees that hold test configurations, relative to the repository root. */
export const TEST_CONFIGURATION_ROOTS = ['packages/core/test/fixtures', 'packages/rules-default/test/fixtures', 'tests/fixtures/site'] as const;
/**
 * Files in those trees that are not configurations: the manifests, by path,
 * so a configuration written as JSON or YAML is never left out for its
 * extension. Dotfiles and Markdown notes are not configurations either.
 */
const NOT_A_CONFIGURATION = new Set(['packages/core/test/fixtures/sanitize/planted/planted.json', 'tests/fixtures/site/samples.yaml']);
const isConfigurationName = (name: string): boolean => !name.startsWith('.') && !name.toLowerCase().endsWith('.md');
/**
 * Directories whose name is not a vendor id: the vendor their files belong
 * to, or null for a platform SentriFlow has no vendor for (those files are
 * not read).
 */
const DIRECTORY_VENDORS: Readonly<Record<string, string | null>> = {
    'cisco-asa': null,
    'cisco-iosxr': null,
    // NVUE startup.yaml: the tests parse it with the Cumulus schema.
    'cumulus-nvue-yaml': 'cumulus-linux',
    // packages/rules-default/test/fixtures uses short names.
    cisco: 'cisco-ios',
    nxos: 'cisco-nxos',
    junos: 'juniper-junos',
    paloalto: 'paloalto-panos',
    cumulus: 'cumulus-linux',
};
/** Files that neither detection nor their directory or name place. */
const FILE_VENDORS: Readonly<Record<string, string>> = {
    // AOS-CX statements that are also generic IOS-like ones: detected as Cisco IOS with low confidence.
    'packages/rules-default/test/fixtures/aruba/aoscx-configured.cfg': 'aruba-aoscx',
    // One generic IOS-like line, detected as Cisco IOS with low confidence.
    'packages/core/test/fixtures/test-external.txt': 'cisco-ios',
};

/**
 * Every test configuration in the repository, with the vendor it belongs to,
 * sorted by path: each file under `TEST_CONFIGURATION_ROOTS` except manifests
 * and notes. Its vendor is the one detection names with high confidence;
 * otherwise its directory's (a vendor id, or `DIRECTORY_VENDORS`), the vendor
 * id its file name starts with, or `FILE_VENDORS`. A file of a platform with
 * no vendor (Cisco ASA, IOS XR) is left out. Throws on a file nothing places,
 * so a new test configuration is never silently left out of the evidence.
 */
export function testConfigurations(root: string, core: Engine['core']): Array<{ path: string; vendor: string }> {
    const vendors = core.getAvailableVendors();
    const byLength = [...vendors].sort((a, b) => b.length - a.length);
    const walk = (dir: string): string[] =>
        readdirSync(join(root, dir), { withFileTypes: true }).flatMap((e) => {
            const path = `${dir}/${e.name}`;
            return e.isDirectory() ? walk(path) : e.isFile() && isConfigurationName(e.name) && !NOT_A_CONFIGURATION.has(path) ? [path] : [];
        });
    const out: Array<{ path: string; vendor: string }> = [];
    for (const path of TEST_CONFIGURATION_ROOTS.filter((dir) => existsSync(join(root, dir))).flatMap(walk).sort(byString)) {
        const detected = core.detectVendorWithConfidence(readFileSync(join(root, path), 'utf8'));
        const segments = path.split('/');
        const dir = segments[segments.length - 2] ?? '';
        const name = segments[segments.length - 1] ?? '';
        let vendor: string | null | undefined;
        if (detected.confidence === 'high' && detected.vendor) vendor = detected.vendor.id;
        else if (vendors.includes(dir)) vendor = dir;
        else if (dir in DIRECTORY_VENDORS) vendor = DIRECTORY_VENDORS[dir];
        else vendor = byLength.find((id) => name.startsWith(id)) ?? FILE_VENDORS[path];
        if (vendor === undefined) throw new SiteDataError(`test configuration ${path} belongs to no vendor: add it to FILE_VENDORS in scripts/site-data/fingerprints.ts`);
        if (vendor !== null) out.push({ path, vendor });
    }
    return out;
}

/**
 * The rule's own examples (both texts of its `RULE_EXAMPLES` entry, run with
 * `runExample`) and its vendors' test configurations: every file
 * `testConfigurations` places with a vendor the rule applies to (all of them
 * for `common` or no vendor), each parsed once with that vendor's schema and
 * run with the one rule. Results are kept per rule, so each rule runs once per
 * configuration.
 */
export function loadEvidence(engine: Engine): Evidence {
    const { core } = engine;
    let placed: Map<string, string[]> | undefined;
    const filesOf = (vendor: string): string[] => {
        if (placed === undefined) {
            placed = new Map();
            for (const { path, vendor: v } of testConfigurations(engine.root, core)) placed.set(v, [...(placed.get(v) ?? []), path]);
        }
        return placed.get(vendor) ?? [];
    };
    const vendors = core.getAvailableVendors();
    const trees = new Map<string, ConfigNode[]>();
    const treeOf = (vendor: string, path: string): ConfigNode[] => {
        let nodes = trees.get(path);
        if (nodes === undefined) {
            nodes = new core.SchemaAwareParser({ vendor: core.getVendor(vendor) }).parse(readFileSync(join(engine.root, path), 'utf8'));
            trees.set(path, nodes);
        }
        return nodes;
    };
    const examples = new WeakMap<IRule, ReturnType<Evidence['examples']>>();
    const configurations = new WeakMap<IRule, ReturnType<Evidence['configurations']>>();
    return {
        examples: (rule) => {
            let out = examples.get(rule);
            if (out === undefined) {
                const ex = engine.examples[rule.id];
                out = ex
                    ? [
                          { name: 'fail', results: engine.runExample(rule, ex.vendor, ex.fail) },
                          { name: 'pass', results: engine.runExample(rule, ex.vendor, ex.pass) },
                      ]
                    : [];
                examples.set(rule, out);
            }
            return out;
        },
        configurations: (rule) => {
            let out = configurations.get(rule);
            if (out === undefined) {
                out = vendors
                    .filter((vendor) => core.ruleAppliesToVendor(rule, vendor))
                    .flatMap((vendor) =>
                        filesOf(vendor).map((path) => ({
                            path,
                            results: new core.RuleEngine().run(treeOf(vendor, path), [rule]).filter((r) => r.ruleId === rule.id),
                        })),
                    );
                configurations.set(rule, out);
            }
            return out;
        },
    };
}

/** The fields of a result that the digest covers, in a fixed order. */
const resultFacts = (r: RuleResult) => ({
    passed: r.passed,
    level: r.level,
    loc: r.loc ? { startLine: r.loc.startLine, endLine: r.loc.endLine } : null,
    nodeId: r.nodeId,
    message: r.message,
});
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * sha256 of every result (passed, level, loc, nodeId, message) the rule gives
 * on each of its examples, by name, and on each test configuration that gives
 * one, by path, paths sorted. A configuration with no result is left out, so a
 * new test file the rule says nothing about does not move the digest.
 *
 * `empty` is true when no result reports a finding (`passed: false`): with no
 * example and no finding on any test configuration, identical results show
 * nothing about what the page describes, so the rule does not clear on them.
 */
export function behaviourDigest(rule: IRule, evidence: Evidence): { digest: string; empty: boolean } {
    const examples = evidence
        .examples(rule)
        .map((e) => ({ name: e.name, results: e.results.map(resultFacts) }))
        .sort((a, b) => byString(a.name, b.name));
    const configurations = evidence
        .configurations(rule)
        .filter((c) => c.results.length > 0)
        .map((c) => ({ path: c.path, results: c.results.map(resultFacts) }))
        .sort((a, b) => byString(a.path, b.path));
    const digest = new Bun.CryptoHasher('sha256').update(JSON.stringify({ examples, configurations })).digest('hex');
    const empty = ![...examples, ...configurations].some((e) => e.results.some((r) => !r.passed));
    return { digest, empty };
}

const defaultEvidence = new WeakMap<Engine, Evidence>();
function evidenceOf(engine: Engine): Evidence {
    let evidence = defaultEvidence.get(engine);
    if (evidence === undefined) defaultEvidence.set(engine, (evidence = loadEvidence(engine)));
    return evidence;
}

/** The rules whose content has `checks` or `why`, sorted by id: the rules a page fingerprint covers. */
function pagedRules(engine: Engine, content: Content): IRule[] {
    return engine.rules
        .filter((rule) => {
            const c = content.rules.get(rule.id);
            return c?.checks !== undefined || c?.why !== undefined;
        })
        .sort((a, b) => byString(a.id, b.id));
}

/** Fingerprint per rule id whose content has `checks` or `why`, sorted by id. */
export function computeFingerprints(engine: Engine, content: Content, read: ReadSource = readSource, evidence: Evidence = evidenceOf(engine)): Record<string, Fingerprint> {
    const jsonRules = new Map<string, JsonRule>();
    for (const file of engine.jsonRuleFiles) for (const r of file.rules as JsonRule[]) jsonRules.set(r.id, r);
    const files = sourceFiles(join(engine.root, RULES_SRC)).map((path) => ({ path, text: read(path) }));
    const resolver = definitionsResolver(read, engine.root, existsSync);
    const namespaces = engine.core.VENDOR_NAMESPACES;

    const out: Record<string, Fingerprint> = {};
    for (const rule of pagedRules(engine, content)) {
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
        const input = JSON.stringify({ source: parts?.source ?? null, helpers: parts?.helpers ?? [], external, json });
        out[rule.id] = {
            source: new Bun.CryptoHasher('sha256').update(input).digest('hex'),
            behaviour: behaviourDigest(rule, evidence).digest,
        };
    }
    return out;
}

/** The ids, among the rules a page fingerprint covers, whose evidence is empty (see `behaviourDigest`), sorted. */
export function emptyEvidence(engine: Engine, content: Content, evidence: Evidence = evidenceOf(engine)): string[] {
    return pagedRules(engine, content)
        .filter((rule) => behaviourDigest(rule, evidence).empty)
        .map((rule) => rule.id);
}

const isFingerprint = (value: unknown): value is Fingerprint =>
    typeof value === 'object' &&
    value !== null &&
    typeof (value as Record<string, unknown>).source === 'string' &&
    typeof (value as Record<string, unknown>).behaviour === 'string';

const RUN = 'bun scripts/site-data/fingerprints.ts';
const rereadMessage = (id: string, why: string): string => `content for ${id} may be stale: ${why}; re-read checks/why, then run ${RUN} --write --reread ${id}`;

/** Why a committed entry no longer clears its page, per stale rule id. */
function staleReasons(committed: Readonly<Record<string, unknown>>, current: Readonly<Record<string, Fingerprint>>, empty: readonly string[]): Map<string, string> {
    const noEvidence = new Set(empty);
    const out = new Map<string, string>();
    for (const [id, now] of Object.entries(current)) {
        const was = committed[id];
        if (was === undefined) continue;
        if (!isFingerprint(was)) out.set(id, 'its committed entry is not a {source, behaviour} fingerprint');
        else if (was.behaviour !== now.behaviour) out.set(id, 'its findings changed');
        else if (was.source !== now.source && noEvidence.has(id)) {
            out.set(id, 'its source moved and it has no finding to compare (no example, no finding on its vendor test configurations)');
        }
    }
    return out;
}

/**
 * The differences between the committed and the current fingerprints.
 * `stale`: the behaviour digest differs (or the committed entry is not a
 * fingerprint), or the source moved on a rule in `empty`, which has no
 * finding to clear it with; the page needs a re-read. `moved`: only the source
 * hash differs. `problems`: an entry missing from, or surplus to, the
 * committed file.
 */
export function compareFingerprints(
    committed: Readonly<Record<string, unknown>>,
    current: Readonly<Record<string, Fingerprint>>,
    empty: readonly string[],
): { stale: string[]; moved: string[]; problems: string[] } {
    const reasons = staleReasons(committed, current, empty);
    const problems: string[] = [];
    for (const id of Object.keys(current)) if (committed[id] === undefined) problems.push(`content for ${id} has no fingerprint (${WRITE})`);
    for (const id of Object.keys(committed)) {
        if (!(id in current)) problems.push(`fingerprint for ${id} has no rule with checks or why: remove it (${WRITE})`);
    }
    return {
        stale: [...reasons].map(([id, why]) => rereadMessage(id, why)),
        moved: movedCleared(committed, current, reasons).map(movedMessage),
        problems,
    };
}

const movedMessage = (id: string): string => `${id}: source moved, behaviour unchanged`;

/** The rules whose source moved and whose behaviour did not, and which are not stale: they clear without a re-read. */
function movedCleared(committed: Readonly<Record<string, unknown>>, current: Readonly<Record<string, Fingerprint>>, stale: ReadonlyMap<string, string>): string[] {
    return Object.entries(current).flatMap(([id, now]) => {
        const was = committed[id];
        return !stale.has(id) && isFingerprint(was) && was.source !== now.source ? [id] : [];
    });
}

/**
 * Updates the fingerprints file at `file` to `current`: records every entry
 * that is new or moved, removes surplus ones, and keeps the committed entry of
 * every stale rule unless `reread` names it. Returns the stale messages left
 * and the rules recorded as moved, cleared (source moved, behaviour unchanged).
 * Throws, writing nothing, when `reread` names a rule with no fingerprint.
 */
export function writeFingerprints(
    file: string,
    current: Readonly<Record<string, Fingerprint>>,
    empty: readonly string[],
    reread: readonly string[] = [],
): { written: number; stale: string[]; cleared: string[] } {
    const unknown = reread.filter((id) => !(id in current));
    if (unknown.length > 0) throw new SiteDataError(`--reread names rules with no checks or why: ${unknown.join(', ')}`);
    const committed: Record<string, unknown> = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>) : {};
    const reviewed = new Set(reread);
    const reasons = staleReasons(committed, current, empty);
    const kept = [...reasons].filter(([id]) => !reviewed.has(id));
    const keep = new Set(kept.map(([id]) => id));
    const next: Record<string, unknown> = {};
    for (const id of Object.keys(current).sort(byString)) next[id] = keep.has(id) ? committed[id] : current[id];
    writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`);
    return { written: Object.keys(next).length, stale: kept.map(([id, why]) => rereadMessage(id, why)), cleared: movedCleared(committed, current, reasons) };
}

/**
 * The moved, cleared list: rules whose source moved while their results on
 * their examples and test configurations did not. A behaviour change those do
 * not exercise clears silently, so a release reviews this list against its
 * CHANGELOG.
 */
function printCleared(ids: readonly string[], out: (line: string) => void, since?: string): void {
    if (ids.length === 0 && since === undefined) return;
    out(`moved, cleared${since === undefined ? '' : ` since ${since}`}: ${ids.length} rules whose source moved and whose findings did not; review them against the CHANGELOG`);
    for (const id of ids) out(`  ${movedMessage(id)}`);
}

/** Where the command line reads and writes, and prints. Injectable so tests can run it on a copy. */
export interface CliEnv {
    engine: Engine;
    content: Content;
    file: string;
    evidence?: Evidence;
    out: (line: string) => void;
    err: (line: string) => void;
    /** Reads a file as it is at a git ref; the default runs `git show <ref>:<path>` in the engine's root. */
    gitShow?: (ref: string, path: string) => string;
}

/** `git show <ref>:<path>` in `root`; throws a SiteDataError naming the ref when git cannot read it. */
function gitShow(root: string): (ref: string, path: string) => string {
    return (ref, path) => {
        const run = Bun.spawnSync(['git', '-C', root, 'show', `${ref}:${path}`], { stdout: 'pipe', stderr: 'pipe' });
        if (run.exitCode !== 0) {
            const why = run.stderr.toString().trim().split('\n')[0] ?? '';
            throw new SiteDataError(`--since ${ref}: cannot read ${path} at that ref${why === '' ? '' : ` (${why})`}`);
        }
        return run.stdout.toString();
    };
}

/**
 * The fingerprints file as it was at `ref`. Throws when the ref or the file is
 * missing, or when the file there is not in the {source, behaviour} format
 * (a release before this format: its list cannot be computed).
 */
function fingerprintsAt(ref: string, show: (ref: string, path: string) => string): Record<string, Fingerprint> {
    if (ref === '' || ref.startsWith('-')) throw new SiteDataError(`--since needs a git ref, not "${ref}"`);
    let parsed: unknown;
    try {
        parsed = JSON.parse(show(ref, FINGERPRINTS_FILE));
    } catch (e) {
        if (e instanceof SiteDataError) throw e;
        throw new SiteDataError(`--since ${ref}: ${FINGERPRINTS_FILE} at that ref is not JSON`);
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new SiteDataError(`--since ${ref}: ${FINGERPRINTS_FILE} at that ref is not an object`);
    const entries = Object.entries(parsed as Record<string, unknown>);
    const bad = entries.filter(([, value]) => !isFingerprint(value)).map(([id]) => id);
    if (bad.length > 0) throw new SiteDataError(`--since ${ref}: ${bad.length} entries of ${FINGERPRINTS_FILE} at that ref are not {source, behaviour} fingerprints (it predates the format)`);
    return Object.fromEntries(entries) as Record<string, Fingerprint>;
}

/**
 *   (no flag)              check: print moved rules; exit 1 on a stale or a missing/surplus entry
 *   --write                record new, moved and surplus entries; keep stale ones; exit 1 if any remain
 *   --write --reread A,B   also record the named stale entries, after their pages were re-read
 *   --evidence             list the rules whose evidence is empty
 *   --since <git ref>      with the check or --write: print the moved, cleared
 *                          list against the fingerprints file at that ref
 *                          (the previous release), which a --write since then
 *                          does not empty
 *
 * Returns the exit code.
 */
export function cli(argv: string[], env: CliEnv): number {
    const { values } = parseArgs({ args: argv, options: { write: { type: 'boolean' }, reread: { type: 'string' }, evidence: { type: 'boolean' }, since: { type: 'string' } } });
    const evidence = env.evidence ?? evidenceOf(env.engine);
    const empty = emptyEvidence(env.engine, env.content, evidence);
    if (values.evidence && (values.write || values.reread !== undefined || values.since !== undefined)) throw new SiteDataError('--evidence takes no other flag');
    if (values.evidence) {
        for (const id of empty) env.out(`${id}: no example and no finding on its vendor test configurations`);
        env.out(`fingerprints: ${empty.length} rules with empty evidence`);
        return 0;
    }
    if (values.reread !== undefined && !values.write) throw new SiteDataError('--reread needs --write');
    const since = values.since === undefined ? undefined : fingerprintsAt(values.since, env.gitShow ?? gitShow(env.engine.root));
    const current = computeFingerprints(env.engine, env.content, readSource, evidence);
    /** The moved, cleared list: against the file at `--since` when given, else `ids` (against the committed file). */
    const printList = (ids: readonly string[]): void =>
        since === undefined ? printCleared(ids, env.out) : printCleared(movedCleared(since, current, staleReasons(since, current, empty)), env.out, values.since);
    if (values.write) {
        const reread = (values.reread ?? '').split(',').map((id) => id.trim()).filter((id) => id !== '');
        const { written, stale, cleared } = writeFingerprints(env.file, current, empty, reread);
        printList(cleared);
        for (const s of stale) env.err(s);
        env.out(`fingerprints: ${written} rules -> ${relative(env.engine.root, env.file).split(sep).join('/')}${stale.length > 0 ? `, ${stale.length} stale kept` : ''}`);
        return stale.length > 0 ? 1 : 0;
    }
    const committed = JSON.parse(readFileSync(env.file, 'utf8')) as Record<string, unknown>;
    const { stale, moved, problems } = compareFingerprints(committed, current, empty);
    printList(movedCleared(committed, current, staleReasons(committed, current, empty)));
    for (const p of [...problems, ...stale]) env.err(p);
    if (stale.length > 0 || problems.length > 0) return 1;
    const n = Object.keys(current).length;
    env.out(moved.length > 0 ? `fingerprints: ${n - moved.length} rules match, ${moved.length} moved, cleared (record them with ${WRITE})` : `fingerprints: ${n} rules match`);
    return 0;
}

if (import.meta.main) {
    (async () => {
        const engine = await loadEngine(REPO);
        const content = loadContent(join(REPO, 'packages/rules-default/content'));
        return cli(process.argv.slice(2), {
            engine,
            content,
            file: join(REPO, FINGERPRINTS_FILE),
            out: (line) => console.log(line),
            err: (line) => console.error(line),
        });
    })().then(
        (code) => process.exit(code),
        (e: unknown) => {
            console.error(`fingerprints: ${e instanceof Error ? e.message : String(e)}`);
            process.exit(1);
        },
    );
}
