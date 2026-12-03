/**
 * Vendor records in the site data file (gecko#60).
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadContent } from '../../scripts/site-data/content';
import { loadEngine } from '../../scripts/site-data/engine';
import { buildVendors } from '../../scripts/site-data/vendors';
import { buildRules } from '../../scripts/site-data/rules';
import { ruleHistory } from '../../scripts/site-data/history';
import type { CorpusSummary } from '../../scripts/corpus/summary';
import type { SiteRule, SiteVendor } from '../../packages/site/src/lib/types';
import type { Engine } from '../../scripts/site-data/types';
import { TIER1_BAR as CORPUS_BAR } from '../../scripts/corpus/analyze';
import { TIER1_BAR } from '../../packages/site/src/lib/text';

const ROOT = resolve(import.meta.dir, '../..');

let engine: Engine;
let summary: CorpusSummary;
let rules: SiteRule[];
let vendors: SiteVendor[];
let order: string[];

beforeAll(async () => {
    engine = await loadEngine(ROOT);
    const content = loadContent(join(ROOT, 'packages/rules-default/content'));
    summary = JSON.parse(readFileSync(join(ROOT, 'docs/corpus-summary.json'), 'utf8')) as CorpusSummary;
    rules = buildRules(engine, content, summary, ruleHistory(ROOT), '2026-12-03');
    vendors = buildVendors(engine, content, summary, rules);
    order = content.vendors.map((v) => v.id);
});

const vendor = (id: string): SiteVendor => {
    const v = vendors.find((x) => x.id === id);
    if (!v) throw new Error(`no vendor ${id}`);
    return v;
};
const round1 = (n: number, d: number): number => Math.round((n / d) * 1000) / 10;

describe('buildVendors', () => {
    it('has 16 vendors in vendors.yaml order', () => {
        expect(vendors.length).toBe(16);
        expect(vendors.map((v) => v.id)).toEqual(order);
    });

    it('uses the line-comment leader: the first leader without a close', () => {
        expect(vendor('cisco-ios').commentLeader).toBe('!');
        expect(vendor('juniper-junos').commentLeader).toBe('#');
        expect(vendor('vyos').commentLeader).toBe('#');
        expect(vendor('paloalto-panos').commentLeader).toBe('//'); // first no-close leader (M2)
        for (const v of vendors) expect(v.commentLeader).not.toBe('');
    });

    it('counts the rules that list each vendor', () => {
        for (const v of vendors) {
            expect(v.ruleCount).toBe(rules.filter((r) => r.vendors.includes(v.id)).length);
        }
    });

    it('turns corpus counts into percentages to one decimal', () => {
        let withCorpus = 0;
        for (const v of vendors) {
            const c = summary.vendors[v.id];
            if (!c) {
                expect(v.corpus).toBeUndefined();
                continue;
            }
            withCorpus++;
            expect(v.corpus).toEqual({
                deviceFiles: c.deviceFiles,
                sources: c.sources,
                detectedPct: round1(c.detectionCorrect, c.deviceFiles),
                parseCleanPct: round1(c.parseClean, c.deviceFiles),
            });
        }
        expect(withCorpus).toBeGreaterThan(0);
        // A known non-integer case: NX-OS detected 52 of 53 files.
        expect(vendor('cisco-nxos').corpus?.detectedPct).toBe(98.1);
    });
});

describe('vendor text holds no corpus numbers (review I8)', () => {
    it('knownGaps keep the gap and leave the numbers to the corpus summary', () => {
        const count = /\b\d+\s+(?:of\b|in the corpus|public\b|device\b|configs?\b|configurations?\b|files?\b|sources?\b)/i;
        const numbered = vendors.flatMap((v) => v.knownGaps.filter((g) => count.test(g)).map((g) => `${v.id}: ${g}`));
        expect(numbered).toEqual([]);
    });

    it('the site states the same Tier 1 bar as the corpus analysis', () => {
        const site: Record<string, number> = { ...TIER1_BAR };
        expect(site).toEqual({
            minFiles: CORPUS_BAR.minFiles,
            minSources: CORPUS_BAR.minSources,
            parseCleanPct: CORPUS_BAR.parseClean * 100,
            detectedPct: CORPUS_BAR.detectionCorrect * 100,
        });
    });
});
