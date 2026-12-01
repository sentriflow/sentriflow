/**
 * Every rule defined in rules-default, shipped or not, and the rule set each
 * vendor would run once every defined rule is exported (decision 0002).
 */

import { Glob } from 'bun';
import { join } from 'path';
import { getAvailableVendors, ruleAppliesToVendor, type IRule } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';
import type { RuleInfo } from './analyze';

const isRule = (v: unknown): v is IRule =>
  typeof v === 'object' &&
  v !== null &&
  typeof (v as { id?: unknown }).id === 'string' &&
  typeof (v as { check?: unknown }).check === 'function';

export interface CorpusRules {
  /** Rule id -> rule, for every rule defined under rules-default/src. */
  byId: Map<string, IRule>;
  info: RuleInfo[];
  /** Vendor id -> rules to run on that vendor's files. */
  byVendor: Map<string, IRule[]>;
}

export async function loadCorpusRules(): Promise<CorpusRules> {
  const srcDir = join(import.meta.dir, '..', '..', 'packages', 'rules-default', 'src');
  const byId = new Map<string, IRule>();
  for (const r of allRules) byId.set(r.id, r);
  for await (const file of new Glob('**/*.ts').scan(srcDir)) {
    const mod = (await import(join(srcDir, file))) as Record<string, unknown>;
    for (const value of Object.values(mod)) {
      const items = Array.isArray(value) ? (value as unknown[]) : [value];
      for (const item of items) if (isRule(item) && !byId.has(item.id)) byId.set(item.id, item);
    }
  }

  const shipped = new Set(allRules.map((r) => r.id));
  const unshipped = [...byId.values()].filter((r) => !shipped.has(r.id));
  const byVendor = new Map<string, IRule[]>();
  for (const vendor of getAvailableVendors()) {
    const rules = [...getRulesByVendor(vendor)];
    const ids = new Set(rules.map((r) => r.id));
    for (const r of unshipped) {
      // NX-OS reuses the IOS rule array (rules-default vendor registry, decision 0002 point 5).
      const applies =
        ruleAppliesToVendor(r, vendor) || (vendor === 'cisco-nxos' && ruleAppliesToVendor(r, 'cisco-ios'));
      if (applies && !ids.has(r.id)) {
        rules.push(r);
        ids.add(r.id);
      }
    }
    byVendor.set(vendor, rules);
  }

  const info: RuleInfo[] = [...byId.values()]
    .map((r) => ({
      id: r.id,
      vendor: Array.isArray(r.vendor) ? r.vendor.join(', ') : (r.vendor ?? 'common'),
      exported: shipped.has(r.id),
      level: r.metadata.level,
    }))
    .sort((a, b) => a.id.localeCompare(b.id));
  return { byId, info, byVendor };
}
