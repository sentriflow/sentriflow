// Per-page docs metadata (packages/docs/lib/page-metadata.ts): the canonical
// URL in the deployed trailing-slash form and social tags from the page's own
// title and description. The built pages are checked by
// packages/docs/scripts/check-head.ts in the docs CI job.

import { describe, expect, test } from 'bun:test';
import { canonicalFor, firstParagraph, pageMetadata } from '../../packages/docs/lib/page-metadata';

describe('docs page metadata', () => {
    test('the canonical is the page URL with a trailing slash', () => {
        expect(canonicalFor(undefined)).toBe('https://docs.sentriflow.com.au/');
        expect(canonicalFor([])).toBe('https://docs.sentriflow.com.au/');
        expect(canonicalFor(['guides', 'cisco-ios-hardening-checklist'])).toBe(
            'https://docs.sentriflow.com.au/guides/cisco-ios-hardening-checklist/',
        );
    });

    test('the first paragraph skips front matter, imports, headings, JSX and code, and drops markup', () => {
        const mdx = [
            '---',
            'title: A page',
            '---',
            '',
            "import { Callout } from 'nextra/components'",
            '',
            '# A page',
            '',
            '<Callout>Not this.</Callout>',
            '',
            '```bash',
            'sentriflow router.conf',
            '',
            'still code',
            '```',
            '',
            'Run **SentriFlow** on a [saved config](/cli/commands) with `sentriflow -f human`.',
            '',
            'Not the second paragraph.',
        ].join('\r\n');
        expect(firstParagraph(mdx)).toBe('Run SentriFlow on a saved config with sentriflow -f human.');
        expect(firstParagraph('# Only a heading\n')).toBeUndefined();
    });

    test('a long first paragraph is cut at a word', () => {
        const text = firstParagraph(`${'word '.repeat(80)}end`);
        expect(text?.endsWith('…')).toBe(true);
        expect(text?.length).toBeLessThanOrEqual(200);
    });

    test('og and twitter tags come from the page; the site name is a suffix', () => {
        const meta = pageMetadata(['cli', 'commands'], { title: 'CLI Commands', description: 'Every flag.' });
        expect(meta.alternates?.canonical).toBe('https://docs.sentriflow.com.au/cli/commands/');
        expect(meta.openGraph).toMatchObject({
            url: 'https://docs.sentriflow.com.au/cli/commands/',
            title: 'CLI Commands – SentriFlow Docs',
            description: 'Every flag.',
            siteName: 'SentriFlow Docs',
        });
        expect(meta.twitter).toMatchObject({ title: 'CLI Commands – SentriFlow Docs', description: 'Every flag.' });
    });

    test('without a description the first paragraph is used', () => {
        const meta = pageMetadata(['x'], { title: 'X' }, '# X\n\nThe first paragraph.\n');
        expect(meta.description).toBe('The first paragraph.');
        expect(meta.openGraph?.description).toBe('The first paragraph.');
    });

    test('a canonical the page sets itself is kept, and og:url follows it', () => {
        const meta = pageMetadata(['rules'], {
            title: 'Rule Catalog',
            description: 'Moved.',
            robots: { index: false, follow: true },
            alternates: { canonical: 'https://www.sentriflow.com.au/rules/' },
        });
        expect(meta.alternates?.canonical).toBe('https://www.sentriflow.com.au/rules/');
        expect(meta.openGraph?.url).toBe('https://www.sentriflow.com.au/rules/');
    });
});
