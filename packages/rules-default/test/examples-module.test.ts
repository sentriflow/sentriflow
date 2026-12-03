import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, test } from 'bun:test';
import { RULE_EXAMPLES, runExample } from '../examples';
import { allRules } from '../src/index';
import { loadContent } from '../../../scripts/site-data/content';

test('examples are importable outside bun:test and keyed by real rule ids', () => {
    const ids = new Set(allRules.map((r) => r.id));
    expect(Object.keys(RULE_EXAMPLES).filter((id) => !ids.has(id))).toEqual([]);
    expect(Object.keys(RULE_EXAMPLES).length).toBeGreaterThan(380);
});

test("runExample returns only the rule's own results", () => {
    const rule = allRules.find((r) => r.id === 'CISCO-SEC-001')!;
    const ex = RULE_EXAMPLES['CISCO-SEC-001']!;
    const results = runExample(rule, ex.vendor, ex.fail);
    expect(results.every((r) => r.ruleId === 'CISCO-SEC-001')).toBe(true);
    expect(results.filter((r) => !r.passed)).toHaveLength(3);
});

test('the examples module does not import bun:test', () => {
    const source = readFileSync(join(import.meta.dir, '../examples/index.ts'), 'utf8');
    expect(source).not.toMatch(/bun:test/);
});

// Example addresses and AS numbers (gecko#60 review Minor 4). The rule pages
// print the examples, so they must not name real networks: IPv4 from RFC 1918
// or RFC 5737, IPv6 from RFC 3849, private AS numbers (RFC 6996). Netmasks,
// wildcard masks, 0.0.0.0/8 (OSPF areas, router ids of 0.x), loopback,
// link-local and multicast are not addresses of a network. An example that
// needs a public AS (RPKI rules skip private and documentation AS numbers)
// uses one from the IANA-unallocated 32-bit block 404381-4199999999, which no
// operator holds. example-addresses-baseline.json lists the examples that
// still break this; it may only shrink, and indexable rules must be clean.

const V4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g;
const V6 = /(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])/gi;
const ASN = /\b(?:remote-as|local-as|peer-as|router bgp|autonomous-system|as-number|remote-as-number|system-as|origin-as|protocols bgp|bgp|asn|as)[\s=]+(\d+)(?![\d.:])/gi;

/** True for a contiguous netmask (ones then zeros). */
const isMask = (n: number): boolean => {
    const inv = ~n >>> 0;
    return ((inv + 1) & inv) === 0;
};

const v4Allowed = (o: number[]): boolean => {
    const [a = 0, b = 0, c = 0, d = 0] = o;
    if (o.some((x) => x > 255)) return true; // not an address
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return true; // RFC 1918
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return true; // RFC 5737
    if (a === 0 || a === 127 || (a === 169 && b === 254) || (a >= 224 && a <= 239)) return true;
    const n = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
    return isMask(n) || isMask(~n >>> 0); // netmask or wildcard mask
};

const v6Allowed = (s: string): boolean =>
    /^2001:0?db8:/i.test(s) || /^fe80:/i.test(s) || /^ff[0-9a-f]{2}:/i.test(s) || s === '::' || s === '::1';

const asnAllowed = (n: number): boolean =>
    (n >= 64512 && n <= 65534) || (n >= 4200000000 && n <= 4294967294) || (n >= 404381 && n <= 4199999999);

/** The addresses and AS numbers in an example that name a real network. */
function realNetworks(text: string): string[] {
    const out: string[] = [];
    for (const m of text.matchAll(V4)) if (!v4Allowed(m.slice(1, 5).map(Number))) out.push(m[0]);
    for (const m of text.matchAll(V6)) {
        const s = m[0];
        if (!s.includes('::') && (s.match(/:/g) ?? []).length !== 7) continue; // times, MAC addresses
        if (!v6Allowed(s)) out.push(s);
    }
    for (const m of text.matchAll(ASN)) if (!asnAllowed(Number(m[1]))) out.push(m[0]);
    return out;
}

describe('example addresses and AS numbers', () => {
    const baseline: string[] = JSON.parse(readFileSync(join(import.meta.dir, 'example-addresses-baseline.json'), 'utf8'));
    const offenders = Object.entries(RULE_EXAMPLES)
        .filter(([, ex]) => realNetworks(`${ex.fail}\n${ex.pass}`).length > 0)
        .map(([id]) => id)
        .sort();

    test('the scanner tells real networks from documentation, private and special ones', () => {
        expect(realNetworks('ip address 1.1.1.1 255.255.255.255\n network 10.0.0.0 0.0.0.7 area 0.0.0.1')).toEqual(['1.1.1.1']);
        expect(realNetworks('neighbor 203.0.113.1 remote-as 1299\n peer-as 65001;\n peer-as 4000000000;')).toEqual(['remote-as 1299']);
        expect(realNetworks('ipv6 address 2001:db8::1/64\n ipv6 address 2600:1f18::1/64\n mac aa:bb:cc:dd:ee:ff\n clock 12:00:00')).toEqual(['2600:1f18::1']);
        expect(realNetworks('router bgp 64500')).toEqual(['router bgp 64500']); // RFC 5398 documentation range is not private
    });

    test('baseline is sorted, unique and only shrinks', () => {
        expect(baseline).toEqual([...new Set(baseline)].sort());
        expect(offenders.filter((id) => !baseline.includes(id))).toEqual([]); // use RFC 5737/3849/1918 addresses and private AS numbers
        expect(baseline.filter((id) => !offenders.includes(id))).toEqual([]); // fixed: remove from the baseline
    });

    test('examples of indexable rules are clean', () => {
        const content = loadContent(join(import.meta.dir, '../content'));
        const indexable = [...content.rules.entries()]
            .filter(([id, c]) => c.title !== undefined && c.why !== undefined && c.checked !== undefined && RULE_EXAMPLES[id] !== undefined)
            .map(([id]) => id);
        expect(indexable.length).toBeGreaterThanOrEqual(18);
        expect(indexable.filter((id) => offenders.includes(id))).toEqual([]);
    });
});
