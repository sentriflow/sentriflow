// Source word runs: report text that a rule page shares with its cited
// sources (decision 0027: a page is written in SentriFlow's own words).
//
//   bun scripts/site-data/source-runs.ts                    # every rule with `checked`
//   bun scripts/site-data/source-runs.ts JUN-BGP-007 ...    # the named rules
//   bun scripts/site-data/source-runs.ts --sources-dir DIR [--save] [--min 8]
//
// For each rule, the page's `title`, `checks` and `why` are compared with the
// text of every source URL in its content file. Every run of at least `--min`
// (default 8) consecutive words that the page shares with a source is printed
// as `<rule id>  <length>  <run>  <url>`, and the script exits 1 when it finds
// one. Words are compared lower-cased, with punctuation and whitespace
// collapsed, apostrophes dropped, hyphens read as spaces and -ise/-ize,
// -yse/-yze and -our/-or spellings read alike. Words inside quotation marks or
// inline code (backticks) do not count towards a run's length, because
// command syntax, statement paths and attributed quotations are not reuse; a
// run may still pass through them.
//
// A source is fetched over the network (HTML stripped to text; an RFC Editor
// `/rfc/rfcNNNN` URL is read as its `.txt`), unless `--sources-dir` holds a
// saved copy named by `sourceFileName(url)` with `.txt` (plain text) or
// `.html` (stripped first). `--save` writes each fetched source there as
// `.txt`. Sources need the network, so this runs when pages are checked, not
// in CI.
//
// A saved copy's name is the URL without its scheme, with other characters
// than letters, digits, `.` and `-` turned into `_`. A name over 200
// characters is shortened to its first 150, `_` and a hash of the URL as
// written, so it fits the file system; for those names alone, `http` and
// `https` or a trailing slash give different names. Names of 200 characters
// or fewer are as before. A copy saved under a longer name before this rule
// (one cited URL had a 203-character name) must be renamed to be found.

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { loadContent } from './content';

const REPO = resolve(import.meta.dir, '../..');
const CONTENT_DIR = 'packages/rules-default/content';
export const DEFAULT_MIN_RUN = 8;

/** One page word: its normalised form, and whether it counts towards a run. */
export interface PageWord {
    word: string;
    counts: boolean;
}

/** A run of words that a page shares with a source. */
export interface Run {
    /** Counted words in the run (words in quotation marks or code excluded). */
    length: number;
    /** The run's normalised words, as they stand on the page. */
    text: string;
}

export interface RuleRun extends Run {
    id: string;
    url: string;
}

const SPELLING: Array<[RegExp, string]> = [
    [/(\w{2})is(e|es|ed|ing|ation|ations|er|ers)$/, '$1iz$2'],
    [/(\w{2})ys(e|es|ed|ing|er|ers)$/, '$1yz$2'],
    [/(\w{2})our(s|ed|ing|able|ite|ites)?$/, '$1or$2'],
];

/** Splits text into normalised words: lower case, punctuation collapsed, British and American spellings alike. */
export function normaliseWords(text: string): string[] {
    return text
        .toLowerCase()
        .replace(/[’‘ʼ']/g, '')
        .split(/[^\p{L}\p{N}]+/u)
        .filter((w) => w !== '')
        .map((w) => SPELLING.reduce((acc, [re, to]) => acc.replace(re, to), w));
}

/** Quotation marks and inline code: the text between each pair does not count. */
const EXCLUDED = /`[^`]*`|"[^"]*"|“[^”]*”/g;

/** Page text as words, with those in quotation marks or inline code marked as not counting. */
export function pageWords(text: string): PageWord[] {
    const out: PageWord[] = [];
    let last = 0;
    for (const m of text.matchAll(EXCLUDED)) {
        const at = m.index ?? 0;
        for (const word of normaliseWords(text.slice(last, at))) out.push({ word, counts: true });
        for (const word of normaliseWords(m[0])) out.push({ word, counts: false });
        last = at + m[0].length;
    }
    for (const word of normaliseWords(text.slice(last))) out.push({ word, counts: true });
    return out;
}

/**
 * Runs of at least `min` counted words that `page` shares with `source`, in
 * page order. From each page word in turn, the longest shared run that starts
 * there is taken (longest by counted words); when it is long enough it is
 * reported and the search resumes after it, as a reader would mark it.
 */
export function findRuns(page: PageWord[], source: string[], min: number = DEFAULT_MIN_RUN): Run[] {
    const at = new Map<string, number[]>();
    source.forEach((w, j) => {
        const list = at.get(w);
        if (list) list.push(j);
        else at.set(w, [j]);
    });
    const runs: Run[] = [];
    let i = 0;
    while (i < page.length) {
        const first = page[i];
        if (!first?.counts) {
            i++;
            continue;
        }
        let bestCount = 0;
        let bestLen = 0;
        for (const j of at.get(first.word) ?? []) {
            let len = 0;
            let count = 0;
            for (;;) {
                const p = page[i + len];
                if (!p || p.word !== source[j + len]) break;
                if (p.counts) count++;
                len++;
            }
            if (count > bestCount || (count === bestCount && len > bestLen)) {
                bestCount = count;
                bestLen = len;
            }
        }
        if (bestCount >= min) {
            const words = page.slice(i, i + bestLen);
            // A run ends on a counted word: trailing quoted or code words add nothing.
            let end = words.length;
            while (end > 0 && !words[end - 1]?.counts) end--;
            runs.push({ length: bestCount, text: words.slice(0, end).map((w) => w.word).join(' ') });
            i += end;
        } else i++;
    }
    return runs;
}

/** Runs shared by any of the page fields with the source text; a run never crosses from one field to the next. */
export function findPageRuns(fields: string[], sourceText: string, min: number = DEFAULT_MIN_RUN): Run[] {
    const source = normaliseWords(sourceText);
    return fields.flatMap((field) => findRuns(pageWords(field), source, min));
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', ndash: '–', mdash: '—', hellip: '…' };

/** HTML to plain text: scripts, styles and comments dropped, tags read as word breaks, entities decoded. */
export function stripHtml(html: string): string {
    return html
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<(script|style|noscript|svg)\b[\s\S]*?<\/\1\s*>/gi, ' ')
        .replace(/<[^>]*>/g, ' ')
        .replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (all, name: string) => {
            if (name[0] === '#') {
                const code = name[1] === 'x' || name[1] === 'X' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
                return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : ' ';
            }
            return ENTITIES[name.toLowerCase()] ?? all;
        })
        .replace(/\s+/g, ' ')
        .trim();
}

/** RFC plain text without the page footers and running headers that break sentences across pages. */
export function stripRfcPages(text: string): string {
    return text
        .split('\f')
        .map((page, n) => {
            const lines = page.split('\n').filter((l) => !/\[Page \d+\]\s*$/.test(l));
            if (n > 0) {
                const head = lines.findIndex((l) => l.trim() !== '');
                if (head >= 0) lines.splice(head, 1);
            }
            return lines.join('\n');
        })
        .join('\n');
}

/** Longest saved-copy name kept as it is; a longer one is shortened so it fits the file system. */
const MAX_NAME = 200;
/** Characters of a long name kept before the hash. */
const KEPT_PREFIX = 150;

/**
 * The file name of a saved copy of `url` in `--sources-dir`, without its extension: the URL
 * without its scheme, with every run of other characters than letters, digits, `.` and `-`
 * replaced by `_` and any trailing `_` dropped. A name longer than 200 characters becomes its
 * first 150 characters, `_` and the first 16 hex characters of the SHA-256 of the URL as given.
 */
export function sourceFileName(url: string): string {
    const name = url
        .replace(/^https?:\/\//, '')
        .replace(/[^A-Za-z0-9.-]+/g, '_')
        .replace(/_+$/, '');
    if (name.length <= MAX_NAME) return name;
    const hash = createHash('sha256').update(url).digest('hex').slice(0, 16);
    return `${name.slice(0, KEPT_PREFIX)}_${hash}`;
}

const RFC = /^https:\/\/www\.rfc-editor\.org\/rfc\/(rfc\d+)\/?$/;

async function fetchSource(url: string): Promise<string> {
    const rfc = RFC.exec(url);
    const target = rfc?.[1] ? `https://www.rfc-editor.org/rfc/${rfc[1]}.txt` : url;
    const res = await fetch(target, { redirect: 'follow', headers: { 'user-agent': 'sentriflow-source-runs' } });
    if (!res.ok) throw new Error(`${target}: HTTP ${res.status}`);
    const body = await res.text();
    const type = res.headers.get('content-type') ?? '';
    if (type.includes('text/plain')) return rfc ? stripRfcPages(body) : body;
    return stripHtml(body);
}

/** The source's text: a saved copy from `dir` when there is one, else fetched (and saved when `save`). */
async function sourceText(url: string, dir: string | undefined, save: boolean): Promise<string> {
    if (dir) {
        const base = join(dir, sourceFileName(url));
        if (existsSync(`${base}.txt`)) return readFileSync(`${base}.txt`, 'utf8');
        if (existsSync(`${base}.html`)) return stripHtml(readFileSync(`${base}.html`, 'utf8'));
    }
    const text = await fetchSource(url);
    if (dir && save) {
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, `${sourceFileName(url)}.txt`), text);
    }
    return text;
}

async function main(): Promise<void> {
    const { values, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            'sources-dir': { type: 'string' },
            save: { type: 'boolean' },
            min: { type: 'string' },
            content: { type: 'string' },
        },
    });
    const min = values.min === undefined ? DEFAULT_MIN_RUN : Number(values.min);
    if (!Number.isInteger(min) || min < 1) throw new Error(`--min must be a positive whole number, not ${values.min}`);
    const dir = values['sources-dir'];
    const content = loadContent(values.content ?? join(REPO, CONTENT_DIR));
    const ids = positionals.length > 0 ? positionals : [...content.rules].filter(([, c]) => c.checked).map(([id]) => id).sort();
    const found: RuleRun[] = [];
    const failed: string[] = [];
    let compared = 0;
    for (const id of ids) {
        const page = content.rules.get(id);
        if (!page) {
            failed.push(`${id}: no content file`);
            continue;
        }
        const fields = [page.title, page.checks, page.why].filter((f): f is string => f !== undefined);
        for (const { url } of page.sources) {
            let text: string;
            try {
                text = await sourceText(url, dir, values.save === true);
            } catch (e) {
                failed.push(`${id}: ${e instanceof Error ? e.message : String(e)}`);
                continue;
            }
            compared++;
            for (const run of findPageRuns(fields, text, min)) {
                found.push({ id, url, ...run });
                console.log(`${id}  ${run.length}  ${run.text}  ${url}`);
            }
        }
    }
    for (const f of failed) console.error(`source-runs: ${f}`);
    const pages = new Set(found.map((r) => r.id)).size;
    console.error(`source-runs: ${ids.length} rules, ${compared} sources compared, ${found.length} runs of ${min} or more words on ${pages} pages`);
    if (found.length > 0 || failed.length > 0) process.exit(1);
}

if (import.meta.main) {
    main().catch((e: unknown) => {
        console.error(`source-runs: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(1);
    });
}
