import { expect } from 'bun:test';
import type { SiteRule } from '../src/lib/types';

/** Compare every filterable row, including complete rows with no adoption links. */
export function expectCoverageLinks(html: string, rules: SiteRule[]): void {
  const rows = [...html.matchAll(/<tr\b[^>]*\bdata-v="[^"]*"[^>]*>([\s\S]*?)<\/tr>/g)];
  const byId = new Map(rules.map((rule) => [rule.id, rule]));
  const seen = new Set<string>();
  for (const [, body = ''] of rows) {
    const id = body.match(/<th scope="row"><a class="mono" href="\/rules\/([^/"]+)\//)?.[1] ?? '';
    const rule = byId.get(id);
    if (!rule) throw new Error(`Unexpected catalogue row ${id}`);
    const expected: [string, string][] = [];
    if (!rule.completeness.examples) expected.push(['/community/#adopt', 'needs example']);
    if (!rule.completeness.title || !rule.completeness.why) expected.push(['/community/#adopt', 'needs explanation']);
    const links = [...body.matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>\(([^<]+)\)<\/a>/g)]
      .filter(([, href, label]) => href === '/community/#adopt' || label?.startsWith('needs '))
      .map(([, href, label]) => [href, label]);
    expect({ id, links }).toEqual({ id, links: expected });
    seen.add(id);
  }
  expect(rows.length).toBe(rules.length);
  expect(seen).toEqual(new Set(byId.keys()));
}
