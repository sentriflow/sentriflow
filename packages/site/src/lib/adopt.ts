import type { SiteRule, SiteVendor } from './types';

export function missingParts(completeness: SiteRule['completeness']): string[] {
  const parts: string[] = [];
  if (!completeness.title) parts.push('title');
  if (!completeness.why) parts.push('explanation');
  if (!completeness.examples) parts.push('example');
  return parts;
}

export function adoptionGroups(rules: SiteRule[], vendors: SiteVendor[]) {
  const unfinished = rules.flatMap((rule) => {
    const needs = missingParts(rule.completeness);
    return needs.length ? [{ rule, needs }] : [];
  });
  return [...vendors]
    .sort((a, b) => Number(b.tier === 'tier1') - Number(a.tier === 'tier1'))
    .flatMap((vendor) => {
      const fired = (r: SiteRule) => r.prevalence[vendor.id]?.filesFired ?? 0;
      const rows = unfinished.filter(({ rule }) => rule.vendors.includes(vendor.id))
        .sort((a, b) => fired(b.rule) - fired(a.rule) || a.rule.id.localeCompare(b.rule.id));
      return rows.length ? [{ vendor, rows }] : [];
    });
}
