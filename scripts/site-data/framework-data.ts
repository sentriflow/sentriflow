// Related controls for the website: the checked framework mappings
// (frameworks.ts, decision 0022) joined to the site's rule records.
//
// The mapping files are validated against this repository's rules. The site
// may be built from an older engine (the latest release tag, while content
// comes from main), so the mappings are first restricted to the rules the
// engine root has (preflight A5). A CIS mapping whose rule runs on none of the
// benchmark's platforms is a mapping error and fails the build (preflight E4).

import { REVIEWED_FRAMEWORKS } from '../../packages/rules-default/src/reviewed-frameworks.mjs';
import { SiteDataError } from './engine';
import { benchmarkVendorProblems, filterToRules, frameworkRefsByRule, listingSource, type Framework } from './frameworks';
import type { SiteFramework, SiteRule } from './types';

/** A framework gets a page, and is shown on rule pages, only with at least this many related rules (0022 §5). */
export const FRAMEWORK_PAGE_MIN_RULES = 5;

/**
 * Restricts `frameworks` to `rules` (the engine root's), fills each rule's
 * `frameworks` with its refs, and returns the site data frameworks. `flag` is
 * FRAMEWORKS_PUBLISHED: a framework is published when it is on, its slug is in
 * `reviewed` (REVIEWED_FRAMEWORKS: its independent review has passed, decisions
 * 0022 and 0025) and it has at least FRAMEWORK_PAGE_MIN_RULES related rules
 * (preflight A7).
 */
export function buildFrameworks(frameworks: Framework[], rules: SiteRule[], flag: boolean, reviewed: readonly string[] = REVIEWED_FRAMEWORKS): SiteFramework[] {
    const live = filterToRules(frameworks, new Set(rules.map((r) => r.id)));
    const problems = benchmarkVendorProblems(live, new Map(rules.map((r) => [r.id, r.vendors])));
    if (problems.length > 0) throw new SiteDataError(`Framework mappings do not match the rules' platforms:\n${problems.map((p) => `  - ${p}`).join('\n')}`);

    const refs = frameworkRefsByRule(live);
    for (const r of rules) r.frameworks = refs.get(r.id) ?? [];

    return live.map((fw) => {
        const sources = new Map((fw.benchmarks ?? []).flatMap((b) => b.listings.map((l) => [l.url, listingSource(l)] as const)));
        if (fw.source !== undefined) sources.set(fw.source.url, fw.source);
        const controls: SiteFramework['controls'] = fw.controls.map((c) => {
            const out: SiteFramework['controls'][number] = {
                id: c.id,
                title: c.title,
                rules: c.rules.map((m) => {
                    const against = sources.get(m.checked.against);
                    // The loader accepts only `against` urls of the file's source or the benchmark's listings.
                    if (against === undefined) throw new SiteDataError(`${fw.slug}: control ${c.id}, rule ${m.id}: unknown source ${m.checked.against}`);
                    return { id: m.id, note: m.note, checked: { against, date: m.checked.date } };
                }),
            };
            if (c.benchmark !== undefined) out.benchmark = c.benchmark;
            return out;
        });
        const ruleCount = new Set(controls.flatMap((c) => c.rules.map((m) => m.id))).size;
        const site: SiteFramework = { slug: fw.slug, name: fw.name, controls, ruleCount, published: flag && reviewed.includes(fw.slug) && ruleCount >= FRAMEWORK_PAGE_MIN_RULES };
        if (fw.version !== undefined) site.version = fw.version;
        if (fw.source !== undefined) site.source = fw.source;
        if (fw.benchmarks !== undefined) {
            site.benchmarks = fw.benchmarks.map((b) => ({
                id: b.id,
                name: b.name,
                version: b.version,
                listings: b.listings.map((l) => ({ level: l.level, title: l.title, url: l.url })),
                vendors: [...b.vendors],
            }));
        }
        return site;
    });
}
