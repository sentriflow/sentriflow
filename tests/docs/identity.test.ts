// The docs site shares its identity with www (site design 1.4 and 2.7):
// the same description ("network configuration linter"), the same primary
// colour, navigation links to www, and every rule id in the docs prose linking
// to its www rule page.

import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { allRules } from '@sentriflow/rules-default';

const ROOT = join(import.meta.dir, '..', '..');
const DOCS = join(ROOT, 'packages', 'docs');
const WWW = 'https://www.sentriflow.com.au';

function walk(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const p = join(dir, name);
        return statSync(p).isDirectory() ? walk(p) : [p];
    });
}

const read = (p: string): string => readFileSync(p, 'utf8').replace(/\r\n/g, '\n');

const ruleIds = [...new Set(allRules.map((r) => r.id))].sort((a, b) => b.length - a.length);
const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const ID_RE = new RegExp(`(?<![\\w-])(?:${ruleIds.map(escape).join('|')})(?![\\w-])`, 'g');
const BARE_CODE_RE = new RegExp(`^\`(?:${ruleIds.map(escape).join('|')})\`$`);

/**
 * Rule ids in MDX prose that are not inside a link to their www rule page.
 * Fenced code blocks, inline code that is not a bare rule id, and URLs are
 * ignored. A bare id in a code span counts, and needs a link around the code.
 */
export function unlinkedRuleIds(mdx: string): string[] {
    const lines: string[] = [];
    let fence: string | null = null;
    for (const line of mdx.split('\n')) {
        const m = /^\s*(`{3,}|~{3,})/.exec(line);
        if (m?.[1]) {
            if (fence === null) fence = m[1][0] ?? null;
            else if (m[1][0] === fence) fence = null;
            continue;
        }
        if (fence === null) lines.push(line);
    }
    let text = lines.join('\n');
    // Links to the right rule page (text may be wrapped in a code span).
    text = text.replace(/\[([^\]\n]*)\]\((https:\/\/www\.sentriflow\.com\.au\/rules\/([^/)\s]+)\/)\)/g, (all, label: string, _u, id: string) =>
        label.replace(/`/g, '') === id ? '' : all
    );
    // Inline code that is not a bare rule id shows a command or a snippet.
    text = text.replace(/`[^`\n]+`/g, (code) => (BARE_CODE_RE.test(code) ? code : ''));
    text = text.replace(/https?:\/\/[^\s)>"']+/g, '');
    return [...text.matchAll(ID_RE)].map((m) => m[0]);
}

describe('unlinkedRuleIds', () => {
    const id = ruleIds[0] ?? 'NET-SEC-001';
    test('flags prose, tables and bare code spans', () => {
        expect(unlinkedRuleIds(`See ${id} here`)).toEqual([id]);
        expect(unlinkedRuleIds(`| \`${id}\` | x |`)).toEqual([`${id}`]);
    });
    test('accepts links, code that shows a command, fences and URLs', () => {
        expect(unlinkedRuleIds(`[${id}](${WWW}/rules/${id}/)`)).toEqual([]);
        expect(unlinkedRuleIds(`[\`${id}\`](${WWW}/rules/${id}/)`)).toEqual([]);
        expect(unlinkedRuleIds(`run \`sentriflow --rule ${id}\``)).toEqual([]);
        expect(unlinkedRuleIds(`\`\`\`bash\n${id}\n\`\`\``)).toEqual([]);
        expect(unlinkedRuleIds(`${WWW}/rules/${id}/`)).toEqual([]);
    });
    test('rejects a link to the wrong page', () => {
        expect(unlinkedRuleIds(`[${id}](/rules)`)).toEqual([id]);
    });
});

describe('docs identity', () => {
    const sources = [...walk(join(DOCS, 'app')), ...walk(join(DOCS, 'components'))].filter((f) => /\.(tsx?|mdx?|css)$/.test(f));

    test('the docs wording is "network configuration linter"', () => {
        for (const file of sources) {
            expect({ file: relative(ROOT, file), hit: /compliance validation/i.test(read(file)) }).toEqual({ file: relative(ROOT, file), hit: false });
        }
        const layout = read(join(DOCS, 'app', 'layout.tsx'));
        expect(layout).toContain('network configuration linter');
        expect(layout).toContain('does not assess or certify compliance');
    });

    test('the MDX descriptions say linter, not compliance validation', () => {
        for (const file of ['integrations/index.mdx', 'guides/automating-network-compliance.mdx']) {
            const head = read(join(DOCS, 'content', file)).split('\n---')[0] ?? '';
            expect(head).not.toMatch(/compliance validation/i);
            expect(head).toMatch(/network configuration linter/i);
        }
    });

    test('the light-mode primary is #0e7490', () => {
        const css = read(join(DOCS, 'styles', 'globals.css'));
        // The first declarations in the file are the light-mode ones; dark mode follows.
        expect(/--primary:\s*(#[0-9a-f]{6})/i.exec(css)?.[1]).toBe('#0e7490');
        expect(/--sf-cyan:\s*(#[0-9a-f]{6})/i.exec(css)?.[1]).toBe('#0e7490');
        expect(/--primary-hover:\s*(#[0-9a-f]{6})/i.exec(css)?.[1]).toBe('#155e75');
    });

    test('the favicon is the www layers SVG', () => {
        expect(read(join(DOCS, 'public', 'favicon.svg'))).toBe(read(join(ROOT, 'packages', 'site', 'public', 'favicon.svg')));
        const layout = read(join(DOCS, 'app', 'layout.tsx'));
        expect(layout).not.toContain('faviconGlyph');
        expect(layout).toContain('/favicon.svg');
        expect(existsSync(join(DOCS, 'public', 'favicon.ico'))).toBe(false);
    });

    test('the layout links to www and keeps Discord on the www redirect', () => {
        const layout = read(join(DOCS, 'app', 'layout.tsx'));
        expect(layout).toContain(`const WWW = '${WWW}'`);
        expect(layout).toContain('${WWW}/play/');
        expect(layout).toContain('${WWW}/rules/');
        expect(layout).toContain('${WWW}/discord');
        expect(layout).not.toContain('discord.gg');
        expect(layout).toContain("url: 'https://www.sentriflow.com.au/'");
        for (const file of walk(join(DOCS, 'content'))) expect({ file, hit: read(file).includes('discord.gg') }).toEqual({ file, hit: false });
    });
});

describe('docs rule ids link to www', () => {
    test('there are rule ids to check', () => {
        expect(ruleIds.length).toBeGreaterThan(500);
    });
    for (const file of walk(join(DOCS, 'content')).filter((f) => f.endsWith('.mdx'))) {
        test(relative(DOCS, file), () => {
            expect(unlinkedRuleIds(read(file))).toEqual([]);
        });
    }
    test('no docs link points at the internal /rules page', () => {
        for (const file of walk(join(DOCS, 'content')).filter((f) => f.endsWith('.mdx'))) {
            if (file.endsWith(join('content', 'rules', 'index.mdx'))) continue;
            expect({ file, hit: /\]\(\/rules\/?\)|href=['"]\/rules\/?['"]/.test(read(file)) }).toEqual({ file, hit: false });
        }
    });
});

describe('docs no longer hosts the rule catalogue', () => {
    const rulesStub = join(DOCS, 'content', 'rules', 'index.mdx');

    test('the /rules/ page is a noindex stub with a canonical link to www', () => {
        const mdx = read(rulesStub);
        expect(mdx).toContain(`${WWW}/rules/`);
        expect(mdx).toContain('index: false');
        expect(mdx).toContain(`canonical: '${WWW}/rules/'`);
        expect(mdx).not.toMatch(/RuleCatalog|rules\.json/);
    });

    test('the catalogue components, extractor and data are gone', () => {
        for (const p of ['components/RuleCatalog.tsx', 'components/RuleCard.tsx', 'components/SeverityBadge.tsx', 'scripts/extract-rules.ts', 'data/rules.json', 'data/vendors.json']) {
            expect({ p, exists: existsSync(join(DOCS, p)) }).toEqual({ p, exists: false });
        }
    });

    test('no docs source imports the deleted components or data', () => {
        const sources = [...walk(join(DOCS, 'app')), ...walk(join(DOCS, 'components')), ...walk(join(DOCS, 'content'))];
        for (const file of sources) {
            expect({ file, hit: /RuleCatalog|SeverityBadge|data\/rules\.json/.test(read(file)) }).toEqual({ file, hit: false });
        }
        expect(read(join(DOCS, 'package.json'))).not.toContain('extract-rules');
    });

    test('nav: one Rules link to www in the layout, and the /rules/ stub hidden from the sidebar', () => {
        const layout = read(join(DOCS, 'app', 'layout.tsx'));
        expect(layout.match(/>Rules<\/a>/g)?.length).toBe(1);
        expect(layout).toContain('<a href={`${WWW}/rules/`}>Rules</a>');
        // Nextra 4 reads only _meta.js/_meta.ts; a _meta.json is silently ignored.
        expect(existsSync(join(DOCS, 'content', '_meta.js'))).toBe(true);
        const meta = read(join(DOCS, 'content', '_meta.js'));
        expect(meta).toMatch(/rules:\s*\{\s*display:\s*'hidden'\s*\}/);
        // No other _meta entry may add a second Rules item or point at the internal stub.
        expect(meta).not.toMatch(/href/);
        expect(existsSync(join(DOCS, 'content', 'rules', '_meta.js'))).toBe(false);
        expect(existsSync(join(DOCS, 'content', 'rules', '_meta.ts'))).toBe(false);
    });

    test('the docs sitemap has no /rules/ URL', () => {
        expect(read(join(DOCS, 'public', 'sitemap.xml'))).not.toContain('/rules/');
    });
});
