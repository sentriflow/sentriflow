/**
 * scripts/site-data/source-runs.ts: the word-run comparison of decision 0027,
 * on synthetic text only (the script itself needs the network and is not run
 * in CI).
 */
import { describe, it, expect } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    findPageRuns,
    findRuns,
    normaliseWords,
    pageWords,
    sourceFileName,
    stripHtml,
    stripRfcPages,
} from '../../scripts/site-data/source-runs';

const SOURCE =
    'The quick brown fox jumps over the lazy dog near the old river bank. ' +
    'Configure the set system ports console statement to log users out when the cable is unplugged.';

describe('normaliseWords', () => {
    it('lower-cases and collapses punctuation, whitespace and hyphens', () => {
        expect(normaliseWords('The  Quick,\n brown-fox (jumps)... over: "the" dog!')).toEqual(['the', 'quick', 'brown', 'fox', 'jumps', 'over', 'the', 'dog']);
    });

    it('drops apostrophes and reads British and American spellings alike', () => {
        expect(normaliseWords("device's authorised behaviour analysed")).toEqual(normaliseWords('devices authorized behavior analyzed'));
    });
});

describe('findRuns', () => {
    const source = normaliseWords(SOURCE);

    it('reports a shared run of eight or more words', () => {
        const runs = findPageRuns(['Here the quick brown fox jumps over the lazy dog, it says.'], SOURCE);
        expect(runs).toEqual([{ length: 9, text: 'the quick brown fox jumps over the lazy dog' }]);
    });

    it('does not report a run of seven words', () => {
        expect(findPageRuns(['A quick brown fox jumps over the lazy cat.'], SOURCE)).toEqual([]);
    });

    it('measures the longest run and reports each separate run once', () => {
        const page = 'The quick brown fox jumps over the lazy dog near the old river. Elsewhere, log users out when the cable is unplugged from it.';
        const runs = findRuns(pageWords(page), source);
        expect(runs.map((r) => r.length)).toEqual([13, 8]);
        expect(runs[1]?.text).toBe('log users out when the cable is unplugged');
    });

    it('takes a lower threshold', () => {
        expect(findPageRuns(['brown fox jumps over'], SOURCE, 4)).toEqual([{ length: 4, text: 'brown fox jumps over' }]);
    });

    it('does not count words in inline code', () => {
        // 11 shared words, 4 of them in backticks: 7 counted.
        const page = 'Configure the `set system ports console` statement to log users out.';
        expect(findPageRuns([page], SOURCE)).toEqual([]);
        expect(findPageRuns([page], SOURCE, 6)).toEqual([{ length: 7, text: 'configure the set system ports console statement to log users out' }]);
    });

    it('does not count words in quotation marks, straight or curly', () => {
        expect(findPageRuns(['Juniper says "the quick brown fox jumps over the lazy dog near the old river".'], SOURCE)).toEqual([]);
        expect(findPageRuns(['Juniper says “the quick brown fox jumps over the lazy dog near the old river”.'], SOURCE)).toEqual([]);
    });

    it('lets a run pass through quoted or code words and counts only the words outside them', () => {
        // 'over the lazy' is quoted: 14 shared words, 11 counted.
        const runs = findPageRuns(['The quick brown fox jumps "over the lazy" dog near the old river bank.'], SOURCE);
        expect(runs).toEqual([{ length: 11, text: 'the quick brown fox jumps over the lazy dog near the old river bank' }]);
    });

    it('never joins two fields into one run', () => {
        expect(findPageRuns(['The quick brown fox', 'jumps over the lazy dog'], SOURCE)).toEqual([]);
    });

    it('finds nothing in an empty page or source', () => {
        expect(findRuns([], normaliseWords(SOURCE))).toEqual([]);
        expect(findPageRuns(['The quick brown fox jumps over the lazy dog near the old river.'], '')).toEqual([]);
    });
});

describe('source text', () => {
    it('strips HTML: scripts, styles and comments dropped, tags read as breaks, entities decoded', () => {
        const html =
            '<html><head><style>p { x: y }</style><script>var a = "the quick";</script></head>' +
            '<body><!-- note --><p>The&nbsp;quick <b>brown</b>&#160;fox&#x20;jumps</p><div>over &amp; out &rsquo;</div></body></html>';
        expect(stripHtml(html)).toBe('The quick brown fox jumps over & out ’');
    });

    it('a word split by tags still matches', () => {
        const html = '<p>The quick <a href="#">brown fox</a> jumps <em>over</em> the lazy dog.</p>';
        expect(findPageRuns(['the quick brown fox jumps over the lazy dog'], stripHtml(html))).toEqual([
            { length: 9, text: 'the quick brown fox jumps over the lazy dog' },
        ]);
    });

    it('drops RFC page footers and running headers so a sentence reads across pages', () => {
        const rfc = 'Intro text\nthe quick brown fox jumps\nSmith                Standards Track                  [Page 1]\n\fRFC 9999               Title                     May 2020\n\nover the lazy dog near the river\n';
        const text = stripRfcPages(rfc);
        expect(text).not.toContain('Page 1');
        expect(text).not.toContain('RFC 9999');
        expect(findPageRuns(['the quick brown fox jumps over the lazy dog'], text)).toHaveLength(1);
    });

    it('names a saved copy after the URL', () => {
        expect(sourceFileName('https://www.rfc-editor.org/rfc/rfc8221')).toBe('www.rfc-editor.org_rfc_rfc8221');
        expect(sourceFileName('https://example.com/docs/a b/page.html')).toBe('example.com_docs_a_b_page.html');
    });

    it('shortens a long name to a stable one of 200 characters or fewer, distinct per URL', () => {
        const prefix = `https://example.com/${'guide/'.repeat(40)}`;
        const a = `${prefix}chapter_0101.html`;
        const b = `${prefix}chapter_0102.html`;
        const nameA = sourceFileName(a);
        expect(nameA.length).toBeLessThanOrEqual(200);
        expect(nameA).toMatch(/^example\.com_guide_guide_.*_[0-9a-f]{16}$/);
        expect(nameA.slice(0, 150)).toBe(`example.com_${'guide_'.repeat(40)}`.slice(0, 150));
        expect(sourceFileName(a)).toBe(nameA);
        expect(sourceFileName(b)).not.toBe(nameA);
        expect(sourceFileName(b).length).toBeLessThanOrEqual(200);
    });

    it('keeps a name of 200 characters and shortens one of 201', () => {
        expect(sourceFileName(`https://${'a'.repeat(200)}`)).toBe('a'.repeat(200));
        expect(sourceFileName(`https://${'a'.repeat(201)}`)).toBe(`${'a'.repeat(150)}_4ce0936cfa95c023`);
    });

    it('gives a known long URL its fixed name, the one its saved copy is stored under', () => {
        const url =
            'https://www.cisco.com/c/en/us/td/docs/switches/datacenter/sw/nx-os/layer2/configuration/guide/' +
            'b_Cisco_Nexus_7000_Series_NX-OS_Layer_2_Switching_Configuration_Guide_Release_5-x/' +
            'b_Cisco_Nexus_7000_Series_NX-OS_Layer_2_Switching_Configuration_Guide_Release_5-x_chapter_0101.html';
        expect(sourceFileName(url)).toBe(
            'www.cisco.com_c_en_us_td_docs_switches_datacenter_sw_nx-os_layer2_configuration_guide_' +
                'b_Cisco_Nexus_7000_Series_NX-OS_Layer_2_Switching_Configuration__114cbd283fc7ad0d',
        );
    });
});

describe('source-runs command', () => {
    function withContent(why: string, saved: string, run: (args: string[]) => void): void {
        const dir = mkdtempSync(join(tmpdir(), 'source-runs-'));
        try {
            mkdirSync(join(dir, 'content', 'rules'), { recursive: true });
            mkdirSync(join(dir, 'sources'));
            const url = 'https://example.com/guide';
            writeFileSync(
                join(dir, 'content', 'rules', 'TEST-001.yaml'),
                `title: Test rule\nwhy: |\n  ${why}\nsources:\n  - title: Guide\n    url: ${url}\nchecked:\n  against: ${url}\n  date: 2026-12-04\n`
            );
            writeFileSync(join(dir, 'content', 'vendors.yaml'), '[]\n');
            writeFileSync(join(dir, 'content', 'removed-rules.yaml'), '[]\n');
            writeFileSync(join(dir, 'sources', `${sourceFileName(url)}.html`), `<p>${saved}</p>`);
            run(['--content', join(dir, 'content'), '--sources-dir', join(dir, 'sources')]);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }
    const script = join(import.meta.dir, '../../scripts/site-data/source-runs.ts');

    it('prints the rule id, length, run and URL, and exits 1, for a run found in a saved copy', () => {
        withContent('The quick brown fox jumps over the lazy dog.', SOURCE, (args) => {
            const r = Bun.spawnSync(['bun', script, ...args]);
            expect(r.exitCode).toBe(1);
            expect(r.stdout.toString()).toBe('TEST-001  9  the quick brown fox jumps over the lazy dog  https://example.com/guide\n');
        });
    });

    it('exits 0 when the page uses its own words', () => {
        withContent('A fast fox leaps a sleepy hound.', SOURCE, (args) => {
            const r = Bun.spawnSync(['bun', script, ...args]);
            expect(r.exitCode).toBe(0);
            expect(r.stdout.toString()).toBe('');
        });
    });
});
