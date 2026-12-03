/** The public rule list as JSON (site design 3.3). Fields only; no content text, no examples. */
import type { APIRoute } from 'astro';
import { getSiteData } from '../../lib/data';
import { ORIGIN } from '../../lib/site';
import { ruleHeading } from '../../lib/text';

export const GET: APIRoute = () => {
  const { build, rules } = getSiteData();
  const body = {
    version: build.version,
    generated: build.date,
    rules: rules.map((r) => ({
      id: r.id,
      title: ruleHeading(r),
      vendors: r.vendors,
      level: r.level,
      levels: r.levels,
      category: r.category,
      cwe: r.cwe,
      remediation: r.remediation,
      description: r.description ?? null,
      url: `${ORIGIN}/rules/${r.id}/`,
      indexable: r.indexable,
    })),
  };
  return new Response(`${JSON.stringify(body, null, 2)}\n`, { headers: { 'Content-Type': 'application/json; charset=utf-8' } });
};
