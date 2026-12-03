/**
 * Playground samples (gecko#60): one per Tier 1 platform, detected with high
 * confidence, each with an error finding, in documentation address space, and
 * the site data carries the same findings the CLI prints.
 */
import { beforeAll, describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { detectVendorWithConfidence } from '../../packages/core/src/index';
import type { SiteData } from '../../packages/site/src/lib/types';
import { buildSiteData } from '../../scripts/site-data';

const ROOT = resolve(import.meta.dir, '../..');
const FIXTURES = join(ROOT, 'tests/fixtures/site');

interface Entry {
    name: string;
    label: string;
    vendor: string;
    file: string;
}

const entries = Bun.YAML.parse(readFileSync(join(FIXTURES, 'samples.yaml'), 'utf8')) as Entry[];
const vendors = Bun.YAML.parse(readFileSync(join(ROOT, 'packages/rules-default/content/vendors.yaml'), 'utf8')) as {
    id: string;
    tier: string;
}[];
const tier1 = vendors.filter((v) => v.tier === 'tier1').map((v) => v.id);
const text = (e: Entry): string => readFileSync(join(FIXTURES, e.file), 'utf8');

const toLong = (ip: string): number => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const RANGES: [string, number][] = [
    ['192.0.2.0', 24], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8],
    ['0.0.0.0', 8], ['255.255.255.0', 24],
];
function allowed(ip: string): boolean {
    const n = toLong(ip);
    return RANGES.some(([base, bits]) => {
        const size = 2 ** (32 - bits);
        return n >= toLong(base) && n < toLong(base) + size;
    });
}

describe('playground samples', () => {
    it('has one kebab-case entry per Tier 1 vendor, in vendors.yaml order', () => {
        expect(entries.length).toBe(7);
        expect(entries.map((e) => e.vendor)).toEqual(tier1);
        for (const e of entries) expect(e.name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
        expect(entries[0]?.name).toBe('cisco-ios-edge');
        expect(entries[0]?.file).toBe('edge-rtr-01.cfg');
    });

    for (const e of entries) {
        describe(e.name, () => {
            it('is detected as its platform with high confidence', () => {
                const d = detectVendorWithConfidence(text(e));
                expect(d.vendor?.id).toBe(e.vendor);
                expect(d.confidence).toBe('high');
            });

            it('is at most 40 lines, LF, and uses only documentation, private or loopback addresses', () => {
                const t = text(e);
                expect(t).not.toContain('\r');
                expect(t.replace(/\n$/, '').split('\n').length).toBeLessThanOrEqual(40);
                // Masks in ios-style configs (255.x) and prefixes are not host addresses.
                for (const m of t.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
                    const ip = m[1] as string;
                    if (ip.startsWith('255.')) continue;
                    expect(allowed(ip)).toBe(true);
                }
            });
        });
    }
});

describe('SiteData.playground', () => {
    let data: SiteData;
    beforeAll(async () => {
        data = await buildSiteData(
            ROOT,
            join(ROOT, 'packages/rules-default/content'),
            join(FIXTURES, 'edge-rtr-01.cfg'),
        );
    }, 120_000);

    it('lists the samples in order with the default first', () => {
        expect(data.playground.defaultSample).toBe('cisco-ios-edge');
        expect(data.playground.samples.map((s) => s.name)).toEqual(entries.map((e) => e.name));
        expect(data.playground.samples.map((s) => s.vendorId)).toEqual(entries.map((e) => e.vendor));
        expect(data.playground.samples.map((s) => s.label)).toEqual(entries.map((e) => e.label));
    });

    it('keeps the exact file text', () => {
        for (const [i, e] of entries.entries()) expect(data.playground.samples[i]?.text).toBe(text(e));
    });

    it('has at least one error per sample and findings equal to the CLI -f json output', () => {
        for (const [i, e] of entries.entries()) {
            const s = data.playground.samples[i];
            if (!s) throw new Error(`missing sample ${e.name}`);
            expect(s.findings.some((f) => f.level === 'error')).toBe(true);
            const p = Bun.spawnSync(
                [process.execPath, 'packages/cli/index.ts', '-f', 'json', '-q', '--no-config', join(FIXTURES, e.file)],
                { cwd: ROOT, env: { ...process.env, NO_COLOR: '1' }, stdout: 'pipe', stderr: 'pipe' },
            );
            const cli = (
                JSON.parse(p.stdout.toString()) as {
                    results: { passed: boolean; ruleId: string; level: string; message: string; loc?: { startLine: number } }[];
                }
            ).results
                .filter((r) => !r.passed)
                .map((r) => `${r.ruleId}|${r.level}|${r.loc ? r.loc.startLine + 1 : 0}|${r.message}`);
            expect(s.findings.map((f) => `${f.ruleId}|${f.level}|${f.line}|${f.message}`)).toEqual(cli);
        }
    }, 120_000);
});
