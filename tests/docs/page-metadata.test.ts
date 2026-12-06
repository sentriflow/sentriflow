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

    test.each([
        ['a paragraph inside a JSX block', "<Callout>\n\nInside callout paragraph.\n\n</Callout>\n\nThe page's own text.", "The page's own text."],
        ['a tab with a command', "<Tabs items={['npm']}>\n  <Tabs.Tab>\n\nnpm i x\n\n  </Tabs.Tab>\n</Tabs>\n\nAfter the tabs.", 'After the tabs.'],
        ['expressions and comments', 'Version {props.version} is out.{/* a note */}', 'Version is out.'],
        ['entities', 'Fish &amp; chips: a &lt; b and x &gt; y.', 'Fish & chips: a < b and x > y.'],
        ['emphasis markers', '***Bold italic*** and __bold__ and _em_ and snake_case_name.', 'Bold italic and bold and em and snake_case_name.'],
        ['a thematic break', '***\n\nAfter the rule.', 'After the rule.'],
        ['a setext heading', 'Heading\n=======\n\nBody text.', 'Body text.'],
        ['a link reference definition', '[ref]: https://example.org\n\nSee [the docs][ref].', 'See the docs.'],
        ['a multi-line import', "import {\n  Callout,\n  Tabs,\n} from 'nextra/components'\n\nProse.", 'Prose.'],
        ['a paragraph that introduces a list', 'SentriFlow can be configured via:\n\n- a file\n- flags\n\nThe real description.', 'The real description.'],
        ['inline JSX keeps its text', 'Press <kbd>Ctrl</kbd> twice.', 'Press Ctrl twice.'],
    ])('the first paragraph skips %s', (_name, mdx, want) => {
        expect(firstParagraph(mdx)).toBe(want);
    });

    test('a long run without spaces is cut hard, not to one character', () => {
        const text = firstParagraph('x'.repeat(400));
        expect(text).toBe(`${'x'.repeat(199)}…`);
    });

    test('a source that does not parse as MDX gives no description', () => {
        expect(firstParagraph('a < b and {unclosed')).toBeUndefined();
    });

    test('a "$&" in a title stays literal', () => {
        const meta = pageMetadata(['x'], { title: 'Cost $& $1', description: 'D.' });
        expect(meta.openGraph?.title).toBe('Cost $& $1 – SentriFlow Docs');
        expect(meta.twitter?.title).toBe('Cost $& $1 – SentriFlow Docs');
    });

    test('a whitespace-only description falls back, and with nothing to fall back to there is none', () => {
        expect(pageMetadata(['x'], { title: 'X', description: '  \n ' }, 'The paragraph.').description).toBe('The paragraph.');
        const none = pageMetadata(['x'], { title: 'X', description: '   ' }, '# X\n');
        expect(none.description).toBeNull();
        expect(none.openGraph?.description).toBeUndefined();
        expect(none.twitter?.description).toBeUndefined();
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
