/**
 * Decision 0026: a rule page's `why` and `checks` rest on vendor documentation
 * or standards pages, never on CIS benchmark text. This guard fails when a rule
 * content file cites a CIS or Tenable benchmark page, as a source or as the
 * `checked.against` url.
 */
import { describe, it, expect } from 'bun:test';
import { loadContent } from '../../scripts/site-data/content';

const CONTENT_DIR = 'packages/rules-default/content';

/** True for a url on cisecurity.org (any subdomain, workbench included) or under tenable.com/audits. */
function isBenchmarkUrl(url: string): boolean {
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        return false;
    }
    const host = parsed.hostname.toLowerCase();
    if (host === 'cisecurity.org' || host.endsWith('.cisecurity.org')) return true;
    const tenable = host === 'tenable.com' || host.endsWith('.tenable.com');
    const path = parsed.pathname.toLowerCase();
    return tenable && (path === '/audits' || path.startsWith('/audits/'));
}

describe('benchmark sources (decision 0026)', () => {
    it('recognises CIS and Tenable benchmark urls', () => {
        expect(isBenchmarkUrl('https://www.tenable.com/audits/items/CIS_Cisco_NX-OS_v1.2.0_L1.audit:abc')).toBe(true);
        expect(isBenchmarkUrl('https://tenable.com/audits/items/ArubaOS-Switch-16.x-Hardening-Guide-v1.0.0.audit:abc')).toBe(true);
        expect(isBenchmarkUrl('https://workbench.cisecurity.org/benchmarks/16139')).toBe(true);
        expect(isBenchmarkUrl('https://www.cisecurity.org/benchmark/cisco')).toBe(true);
        expect(isBenchmarkUrl('https://cisecurity.org/')).toBe(true);
    });

    it('leaves vendor and standards urls alone', () => {
        expect(isBenchmarkUrl('https://www.tenable.com/blog/telnet')).toBe(false);
        expect(isBenchmarkUrl('https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html')).toBe(false);
        expect(isBenchmarkUrl('https://www.rfc-editor.org/rfc/rfc4251')).toBe(false);
        expect(isBenchmarkUrl('https://example.com/cisecurity.org/audits')).toBe(false);
    });

    it('no rule content file cites a CIS or Tenable benchmark page', () => {
        const content = loadContent(CONTENT_DIR);
        const cited: string[] = [];
        for (const [id, rule] of content.rules) {
            for (const s of rule.sources) if (isBenchmarkUrl(s.url)) cited.push(`${id}: ${s.url}`);
            if (rule.checked && isBenchmarkUrl(rule.checked.against)) cited.push(`${id}: checked.against ${rule.checked.against}`);
        }
        expect(cited).toEqual([]);
    });
});
