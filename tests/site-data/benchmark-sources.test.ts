/**
 * Decision 0026: a rule page's `why` and `checks` rest on vendor documentation
 * or standards pages, never on third-party security benchmark text. This guard
 * fails when a rule content file cites a benchmark page (cisecurity.org or
 * tenable.com/audits), as a source or as the `checked.against` url (normalised,
 * and through archive.org wrappers), or names the benchmark publisher in its
 * title, why, checks, knownIssue or source titles.
 */
import { describe, it, expect } from 'bun:test';
import { loadContent } from '../../scripts/site-data/content';
import type { RuleContent } from '../../scripts/site-data/content';

const CONTENT_DIR = 'packages/rules-default/content';

/** Percent-decode repeatedly (at most three rounds), stopping at the first malformed sequence. */
function percentDecode(text: string): string {
    let out = text;
    for (let i = 0; i < 3; i++) {
        let next: string;
        try {
            next = decodeURIComponent(out);
        } catch {
            return out;
        }
        if (next === out) return out;
        out = next;
    }
    return out;
}

/** Host and path of a url, normalised: lower case, no trailing dot on the host, `//` in the path collapsed. */
function hostAndPath(url: string): { host: string; path: string; rest: string } | undefined {
    let parsed: URL;
    try {
        parsed = new URL(percentDecode(url));
    } catch {
        return undefined;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    const rest = percentDecode(parsed.pathname + parsed.search);
    const path = percentDecode(parsed.pathname).replace(/\/{2,}/g, '/').toLowerCase();
    return { host, path, rest };
}

const onDomain = (host: string, domain: string): boolean => host === domain || host.endsWith(`.${domain}`);

/** A host name followed by an optional path, with or without a scheme, as archive.org embeds it. */
const EMBEDDED_URL = /(?:https?:\/+)?((?:[a-z0-9-]+\.)+[a-z]{2,})\.?(\/[^\s?#&]*)?/gi;

/**
 * True for a url on cisecurity.org (any subdomain, workbench included) or under
 * tenable.com/audits, after normalising it, and for an archive.org url that
 * wraps one.
 */
function isBenchmarkUrl(url: string, depth = 0): boolean {
    const parts = hostAndPath(url);
    if (!parts) return false;
    const { host, path, rest } = parts;
    if (onDomain(host, 'cisecurity.org')) return true;
    if (onDomain(host, 'tenable.com') && (path === '/audits' || path.startsWith('/audits/'))) return true;
    if (onDomain(host, 'archive.org') && depth === 0) {
        for (const m of rest.matchAll(EMBEDDED_URL)) {
            const inner = m[1];
            if (inner === undefined || onDomain(inner.toLowerCase(), 'archive.org')) continue;
            if (isBenchmarkUrl(`https://${inner}${m[2] ?? '/'}`, depth + 1)) return true;
        }
    }
    return false;
}

/**
 * True when prose names the benchmark publisher: the acronym in any letter case,
 * alone or with a version (`v8`), the full name in either spelling across line
 * breaks and repeated spaces, or the publisher's domain name.
 */
function mentionsBenchmark(text: string): boolean {
    return (
        /\bcis(?:v?\d[\w.]*)?\b/i.test(text) ||
        /\bcent(?:er|re)\s+for\s+internet\s+security\b/i.test(text) ||
        /cisecurity/i.test(text)
    );
}

/** The prose fields of a rule page that name the benchmark publisher. */
function fieldsNamingBenchmark(rule: RuleContent): string[] {
    const texts: [string, string | undefined][] = [
        ['title', rule.title],
        ['why', rule.why],
        ['checks', rule.checks],
        ['knownIssue', rule.knownIssue],
        ...rule.sources.map((s): [string, string] => ['source title', s.title]),
    ];
    return texts.filter(([, text]) => text !== undefined && mentionsBenchmark(text)).map(([field]) => field);
}

describe('benchmark sources (decision 0026)', () => {
    it('recognises benchmark urls', () => {
        expect(isBenchmarkUrl('https://www.tenable.com/audits/items/NX-OS_v1.2.0_L1.audit:abc')).toBe(true);
        expect(isBenchmarkUrl('https://tenable.com/audits/items/ArubaOS-Switch-16.x-Hardening-Guide-v1.0.0.audit:abc')).toBe(true);
        expect(isBenchmarkUrl('https://workbench.cisecurity.org/benchmarks/16139')).toBe(true);
        expect(isBenchmarkUrl('https://www.cisecurity.org/benchmark/cisco')).toBe(true);
        expect(isBenchmarkUrl('https://cisecurity.org/')).toBe(true);
    });

    it('normalises a url before matching', () => {
        expect(isBenchmarkUrl('https://www.tenable.com//audits/items/x.audit:abc')).toBe(true);
        expect(isBenchmarkUrl('https://www.tenable.com/%61udits/items/x')).toBe(true);
        expect(isBenchmarkUrl('https://www.tenable.com./audits/items/x')).toBe(true);
        expect(isBenchmarkUrl('https://workbench.cisecurity.org./benchmarks/16139')).toBe(true);
        expect(isBenchmarkUrl('https://WWW.Tenable.com/AUDITS/items/x')).toBe(true);
    });

    it('sees through archive.org wrappers', () => {
        expect(isBenchmarkUrl('https://web.archive.org/web/20250101000000/https://www.tenable.com/audits/items/x')).toBe(true);
        expect(isBenchmarkUrl('https://web.archive.org/web/2025/workbench.cisecurity.org/benchmarks/16139')).toBe(true);
        expect(isBenchmarkUrl('https://web.archive.org/web/20250101000000*/https%3A%2F%2Fwww.cisecurity.org%2Fbenchmark')).toBe(true);
        expect(isBenchmarkUrl('https://archive.org/wayback/available?url=tenable.com/audits/items/x')).toBe(true);
        expect(isBenchmarkUrl('https://web.archive.org/web/2025/https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html')).toBe(false);
    });

    it('recognises benchmark names in prose', () => {
        expect(mentionsBenchmark('The CIS benchmark recommends SSH.')).toBe(true);
        expect(mentionsBenchmark('Center for Internet Security, item 1.2.7')).toBe(true);
        expect(mentionsBenchmark('the center for internet security says')).toBe(true);
        expect(mentionsBenchmark('Reads `ip ssh` (CISCO-SEC-001) on Cisco IOS.')).toBe(false);
        expect(mentionsBenchmark('precise timekeeping')).toBe(false);
    });

    it('recognises wrapped, British, lower-case and versioned forms', () => {
        expect(mentionsBenchmark('the Center for\n  Internet Security')).toBe(true);
        expect(mentionsBenchmark('the Center  for Internet  Security')).toBe(true);
        expect(mentionsBenchmark('the Centre for Internet Security')).toBe(true);
        expect(mentionsBenchmark('the cis benchmark')).toBe(true);
        expect(mentionsBenchmark('CISv8 control 4.1')).toBe(true);
        expect(mentionsBenchmark('see cisecurity for the text')).toBe(true);
    });

    it('does not flag vendor names and other acronyms', () => {
        for (const text of ['Cisco IOS', 'CISCO-SEC-001', 'CISA advisory', 'ACIS server', 'Cisco Nexus 9000']) {
            expect({ text, hit: mentionsBenchmark(text) }).toEqual({ text, hit: false });
        }
    });

    it('scans every prose field of a rule page', () => {
        const base: RuleContent = { sources: [] };
        expect(fieldsNamingBenchmark({ ...base, title: 'Telnet must be off (CIS 1.2.7)' })).toEqual(['title']);
        expect(fieldsNamingBenchmark({ ...base, knownIssue: 'The CIS default differs.' })).toEqual(['knownIssue']);
        expect(fieldsNamingBenchmark({ ...base, why: 'Cisco says so.', checks: 'Reads `feature telnet`.' })).toEqual([]);
        expect(
            fieldsNamingBenchmark({ ...base, sources: [{ title: 'Centre for Internet Security item', url: 'https://example.com/' }] })
        ).toEqual(['source title']);
    });

    it('leaves vendor and standards urls alone', () => {
        expect(isBenchmarkUrl('https://www.tenable.com/blog/telnet')).toBe(false);
        expect(isBenchmarkUrl('https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html')).toBe(false);
        expect(isBenchmarkUrl('https://www.rfc-editor.org/rfc/rfc4251')).toBe(false);
        expect(isBenchmarkUrl('https://example.com/cisecurity.org/audits')).toBe(false);
    });

    it('no rule content file cites a benchmark page', () => {
        const content = loadContent(CONTENT_DIR);
        const cited: string[] = [];
        for (const [id, rule] of content.rules) {
            for (const s of rule.sources) if (isBenchmarkUrl(s.url)) cited.push(`${id}: ${s.url}`);
            if (rule.checked && isBenchmarkUrl(rule.checked.against)) cited.push(`${id}: checked.against ${rule.checked.against}`);
        }
        expect(cited).toEqual([]);
    });

    it('no rule page names a benchmark in its prose', () => {
        const content = loadContent(CONTENT_DIR);
        const named: string[] = [];
        for (const [id, rule] of content.rules) for (const field of fieldsNamingBenchmark(rule)) named.push(`${id}: ${field}`);
        expect(named).toEqual([]);
    });
});
