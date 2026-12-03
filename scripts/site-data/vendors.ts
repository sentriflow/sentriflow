// Vendor records for the website (gecko#60): the content file's platforms in
// its order, joined with the engine's comment syntax, the rule count and the
// corpus numbers.

import type { CorpusSummary } from '../corpus/summary';
import type { Content } from './content';
import { SiteDataError } from './engine';
import type { Engine, SiteRule, SiteVendor } from './types';

/** A percentage of `part` in `whole`, rounded to one decimal. */
function pct(part: number, whole: number): number {
    return whole === 0 ? 0 : Math.round((part / whole) * 1000) / 10;
}

/**
 * The line-comment leader for example configs (ruling M2): the first leader of
 * `getCommentLeaders` that has no `close`. Block-comment leaders such as
 * `/*` come first for Junos, VyOS and PAN-OS and are not what a config line uses.
 */
function commentLeader(engine: Engine, id: string): string {
    const leader = engine.core.getCommentLeaders(engine.core.getVendor(id)).find((l) => !l.close);
    if (!leader) throw new SiteDataError(`Vendor ${id} has no line-comment leader`);
    return leader.open;
}

export function buildVendors(engine: Engine, content: Content, corpus: CorpusSummary, rules: readonly SiteRule[]): SiteVendor[] {
    return content.vendors.map((v) => {
        const record: SiteVendor = {
            id: v.id,
            name: v.name,
            shortName: v.shortName,
            tier: v.tier,
            ruleCount: rules.filter((r) => r.vendors.includes(v.id)).length,
            commentLeader: commentLeader(engine, v.id),
            exportCommands: v.exportCommands,
            knownGaps: v.knownGaps,
            guides: v.guides,
        };
        const c = corpus.vendors[v.id];
        if (c) {
            record.corpus = {
                deviceFiles: c.deviceFiles,
                sources: c.sources,
                detectedPct: pct(c.detectionCorrect, c.deviceFiles),
                parseCleanPct: pct(c.parseClean, c.deviceFiles),
            };
        }
        return record;
    });
}
