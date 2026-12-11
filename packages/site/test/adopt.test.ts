import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { adoptionGroups, missingParts } from '../src/lib/adopt';
import { getSiteData } from '../src/lib/data';
import { repoPath } from '../src/lib/repo';

const data = getSiteData();
const html = readFileSync(repoPath('packages/site/dist/community/index.html'), 'utf8');

test('adoption uses each completeness flag, including title-only gaps and the empty state', () => {
  expect(missingParts({ title: false, why: true, examples: true })).toEqual(['title']);
  expect(missingParts({ title: true, why: false, examples: false })).toEqual(['explanation', 'example']);
  expect(missingParts({ title: true, why: true, examples: true })).toEqual([]);
  expect(adoptionGroups(data.rules.filter((r) => r.indexable), data.vendors)).toEqual([]);
});

test('community lists only unfinished rules on every matching platform, Tier 1 first and then by files flagged', () => {
  const incomplete = data.rules.filter((r) => !r.indexable);
  const groups = [...html.matchAll(/<details class="disclose" data-platform="([^"]+)">([\s\S]*?)<\/details>/g)];
  const vendors = [...data.vendors].filter((v) => incomplete.some((r) => r.vendors.includes(v.id)))
    .sort((a, b) => Number(b.tier === 'tier1') - Number(a.tier === 'tier1'));
  const emptyMessage = 'Every rule page has a title, a reviewed explanation and examples.';
  expect(html.includes(emptyMessage)).toBe(incomplete.length === 0);
  expect(html.includes('class="adopt-table"')).toBe(incomplete.length > 0);
  if (incomplete.length > 0) {
    const noun = incomplete.length === 1 ? 'page' : 'pages';
    expect(html).toContain(`<strong>${incomplete.length} unfinished rule ${noun}</strong>`);
  }
  expect(groups.map((g) => g[1])).toEqual(vendors.map((v) => v.id));
  expect(html).not.toContain('/labels/good-first-rule');
  for (const [, vendor = '', section = ''] of groups) {
    const rules = incomplete.filter((r) => r.vendors.includes(vendor)).sort((a, b) =>
      (b.prevalence[vendor]?.filesFired ?? 0) - (a.prevalence[vendor]?.filesFired ?? 0) || a.id.localeCompare(b.id));
    const rows = [...section.matchAll(/<tr data-rule="([^"]+)">([\s\S]*?)<\/tr>/g)];
    expect(rows.map((m) => m[1])).toEqual(rules.map((r) => r.id));
    rules.forEach((r, index) => {
      const row = rows[index]?.[2] ?? '';
      expect(row).toContain(`href="/rules/${r.id}/"`);
      expect(row).toContain(`href="/vendors/${vendor}/"`);
      expect(row.includes('/edit/main/packages/rules-default/examples/index.ts')).toBe(!r.completeness.examples);
      expect(row.includes(`/edit/main/packages/rules-default/content/rules/${r.id}.yaml`)).toBe(!r.completeness.title || !r.completeness.why);
      expect(row.includes('>explanation<')).toBe(!r.completeness.why);
      expect(row.includes('>example<')).toBe(!r.completeness.examples);
      expect(row.includes('>title<')).toBe(!r.completeness.title);
    });
  }
});
