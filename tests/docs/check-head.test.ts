// Mutation tests for packages/docs/scripts/check-head.ts, the post-build check
// of the docs head: it passes on a correct export and fails on each defect.

import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const SCRIPT = join(import.meta.dir, '..', '..', 'packages', 'docs', 'scripts', 'check-head.ts');
const ORIGIN = 'https://docs.sentriflow.com.au';

interface Page {
    path: string;
    title: string;
    description: string;
}

const PAGES: Page[] = [
    { path: '/', title: 'Home page', description: 'What the home page is about.' },
    { path: '/guides/cisco-ios-hardening-checklist/', title: 'Checklist', description: 'What the checklist covers.' },
    { path: '/guides/fleet-policy/', title: 'Fleet policy', description: 'How to assess and enforce a fleet policy.' },
    { path: '/getting-started/installation/', title: 'Installation', description: 'How to install it.' },
];

function head(p: Page, extra = ''): string {
    const title = `${p.title} – SentriFlow Docs`;
    const url = `${ORIGIN}${p.path}`;
    return [
        '<!DOCTYPE html><html><head>',
        `<title>${title}</title>`,
        `<meta name="description" content="${p.description}"/>`,
        `<link rel="canonical" href="${url}"/>`,
        `<meta property="og:title" content="${title}"/>`,
        `<meta property="og:description" content="${p.description}"/>`,
        `<meta property="og:url" content="${url}"/>`,
        '<meta property="og:site_name" content="SentriFlow Docs"/>',
        `<meta name="twitter:title" content="${title}"/>`,
        `<meta name="twitter:description" content="${p.description}"/>`,
        extra,
        '</head><body></body></html>',
    ].join('');
}

/** Writes an export of PAGES, with `mutate` applied to each page's HTML, and runs the check on it. */
function check(mutate: (html: string, p: Page) => string = (h) => h, pages: Page[] = PAGES): { code: number; out: string } {
    const dir = mkdtempSync(join(tmpdir(), 'check-head-'));
    try {
        for (const p of pages) {
            const folder = join(dir, ...p.path.split('/').filter(Boolean));
            mkdirSync(folder, { recursive: true });
            writeFileSync(join(folder, 'index.html'), mutate(head(p), p));
        }
        const run = Bun.spawnSync(['bun', SCRIPT, dir], { stdout: 'pipe', stderr: 'pipe' });
        return { code: run.exitCode, out: `${run.stdout.toString()}${run.stderr.toString()}` };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

const home = (p: Page): boolean => p.path === '/';

describe('check-head', () => {
    test('passes on a correct export', () => {
        const r = check();
        expect(r.out).toContain(`Head check passed: ${PAGES.length} pages`);
        expect(r.code).toBe(0);
    });

    test.each([
        ['a second canonical', (h: string, p: Page) => (home(p) ? h.replace('</head>', '<link rel="canonical" href="https://example.org/x"/></head>') : h), 'canonical tags, expected exactly one'],
        ['a leftover default og:title', (h: string, p: Page) => (home(p) ? h.replace('</head>', '<meta property="og:title" content="SentriFlow Documentation"/></head>') : h), 'og:title'],
        ['a leftover default og:description', (h: string, p: Page) => (home(p) ? h.replace('</head>', '<meta property="og:description" content="A network configuration linter"/></head>') : h), 'site-wide default'],
        ['a second twitter:description', (h: string, p: Page) => (home(p) ? h.replace('</head>', '<meta name="twitter:description" content="Other."/></head>') : h), 'twitter:description tags'],
        ['no canonical', (h: string, p: Page) => (home(p) ? h.replace(/<link rel="canonical"[^>]*>/, '') : h), 'no <link rel="canonical">'],
        ['a canonical to another page', (h: string, p: Page) => (home(p) ? h.replace(`href="${ORIGIN}/"`, `href="${ORIGIN}/other/"`) : h), 'canonical is'],
        ['a canonical without the trailing slash', (h: string) => h.replace(`href="${ORIGIN}/getting-started/installation/"`, `href="${ORIGIN}/getting-started/installation"`), 'canonical is'],
        ['og:url that differs from the canonical', (h: string, p: Page) => (home(p) ? h.replace(/(og:url" content=")[^"]*/, '$1https://example.org/') : h), 'og:url is'],
        ['og:title that differs from the title', (h: string, p: Page) => (home(p) ? h.replace(/(og:title" content=")[^"]*/, '$1Something else – SentriFlow Docs') : h), 'differs from <title>'],
        ['an og:description shared by two pages', (h: string) => h.replace(/(og:description" content=")[^"]*/, '$1Same.').replace(/(name="description" content=")[^"]*/, '$1Same.').replace(/(twitter:description" content=")[^"]*/, '$1Same.'), 'shares "Same."'],
    ])('fails on %s', (_name, mutate, message) => {
        const r = check(mutate);
        expect(r.out).toContain(message);
        expect(r.code).toBe(1);
    });

    test.each(PAGES.map((p) => p.path))('fails when the required page %s is missing', (path) => {
        const r = check(undefined, PAGES.filter((p) => p.path !== path));
        expect(r.out).toContain(`${path}: page not found`);
        expect(r.code).toBe(1);
    });

    test('a noindex page may point its canonical elsewhere', () => {
        const extra: Page = { path: '/rules/', title: 'Rule Catalog', description: 'Moved.' };
        const r = check(
            (h, p) => (p.path === '/rules/' ? h.replaceAll(`${ORIGIN}/rules/`, 'https://www.sentriflow.com.au/rules/').replace('</head>', '<meta name="robots" content="noindex, follow"/></head>') : h),
            [...PAGES, extra],
        );
        expect(r.code).toBe(0);
    });
});
