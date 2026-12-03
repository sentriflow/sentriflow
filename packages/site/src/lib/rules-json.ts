/**
 * The body of /rules/rules.json (site design 3.3): fields only, no content
 * text and no examples. A build without a release tag says so: `build` is
 * "development" and `commit` names the checkout (review I1).
 */
import { ruleHeading } from './text';
import type { SiteData, SiteRule } from './types';

export interface RulesJson {
  version: string;
  build?: 'development';
  commit?: string;
  generated: string;
  rules: Array<{
    id: string;
    title: string;
    vendors: string[];
    level: SiteRule['level'];
    levels: SiteRule['levels'];
    category: string;
    cwe: string[];
    remediation: string;
    description: string | null;
    url: string;
    indexable: boolean;
  }>;
}

export function rulesJson(build: SiteData['build'], rules: SiteRule[], origin: string): RulesJson {
  return {
    version: build.version,
    ...(build.tag === undefined ? { build: 'development' as const, commit: build.commit } : {}),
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
      url: `${origin}/rules/${r.id}/`,
      indexable: r.indexable,
    })),
  };
}
