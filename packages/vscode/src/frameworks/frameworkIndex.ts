/**
 * Framework mappings in the extension: the related controls of each rule
 * (decision 0022, "related controls", never an assessment), the Rules view
 * filter and the grouping by framework and control.
 *
 * Pure module: no `vscode` import, so it runs under `bun test`. The data comes
 * from the build (scripts/framework-data.ts, through bundled.ts) and holds only
 * the frameworks the website publishes.
 */

/** One control of a bundled framework, with the ids of its related rules. */
export interface BundledControl {
  readonly id: string;
  readonly title: string;
  readonly ruleIds: readonly string[];
}

/** A framework the website publishes, as the build bundles it. */
export interface BundledFramework {
  /** 'nist-csf' */
  readonly slug: string;
  /** The site's frameworkLabel: 'NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1'. */
  readonly label: string;
  /** The site's frameworkDisclaimer for this framework. */
  readonly disclaimer: string;
  /** The site's frameworkTitleNote; PCI DSS only. */
  readonly titleNote?: string;
  /** 'https://www.sentriflow.com.au/frameworks/<slug>/' */
  readonly pageUrl: string;
  /** In file order. */
  readonly controls: readonly BundledControl[];
}

/** A control a rule is related to, with its framework. */
export interface RelatedControl {
  readonly framework: BundledFramework;
  readonly control: BundledControl;
}

export interface FrameworkIndex {
  readonly frameworks: readonly BundledFramework[];
  get(slug: string): BundledFramework | undefined;
  /** The ids of the rules related to any control of the framework; empty for an unknown slug. */
  relatedRuleIds(slug: string): ReadonlySet<string>;
  /** The related controls of a rule, in framework order, then file order. */
  controlsForRule(ruleId: string): readonly RelatedControl[];
}

const NO_RULE_IDS: ReadonlySet<string> = new Set<string>();
const NO_CONTROLS: readonly RelatedControl[] = [];

export function buildFrameworkIndex(frameworks: readonly BundledFramework[]): FrameworkIndex {
  const bySlug = new Map<string, BundledFramework>();
  const ruleIdsBySlug = new Map<string, ReadonlySet<string>>();
  const byRule = new Map<string, RelatedControl[]>();
  for (const framework of frameworks) {
    bySlug.set(framework.slug, framework);
    const ids = new Set<string>();
    for (const control of framework.controls) {
      for (const ruleId of control.ruleIds) {
        ids.add(ruleId);
        const related = byRule.get(ruleId);
        if (related === undefined) byRule.set(ruleId, [{ framework, control }]);
        else related.push({ framework, control });
      }
    }
    ruleIdsBySlug.set(framework.slug, ids);
  }
  return {
    frameworks,
    get: (slug) => bySlug.get(slug),
    relatedRuleIds: (slug) => ruleIdsBySlug.get(slug) ?? NO_RULE_IDS,
    controlsForRule: (ruleId) => byRule.get(ruleId) ?? NO_CONTROLS,
  };
}

/** The `sentriflow.frameworkFilter` value that shows every rule. */
export const FRAMEWORK_FILTER_ALL = 'all';

/** What the Rules view shows: every rule, one framework's related rules, or every rule for a value naming no bundled framework. */
export type FrameworkFilter =
  | { readonly kind: 'all' }
  | { readonly kind: 'framework'; readonly framework: BundledFramework }
  | { readonly kind: 'unknown'; readonly value: string };

/** Reads the `sentriflow.frameworkFilter` setting: `all`, a missing or empty value and any non-string show every rule. */
export function resolveFrameworkFilter(setting: unknown, index: FrameworkIndex): FrameworkFilter {
  if (typeof setting !== 'string' || setting === '' || setting === FRAMEWORK_FILTER_ALL) return { kind: 'all' };
  const framework = index.get(setting);
  return framework === undefined ? { kind: 'unknown', value: setting } : { kind: 'framework', framework };
}

/** The rules the filter shows, in input order. It never adds a rule; `all` and `unknown` return a copy of `rules`. */
export function narrowToFramework<T extends { readonly id: string }>(rules: readonly T[], filter: FrameworkFilter, index: FrameworkIndex): T[] {
  if (filter.kind !== 'framework') return [...rules];
  const related = index.relatedRuleIds(filter.framework.slug);
  return rules.filter((rule) => related.has(rule.id));
}

export interface ControlGroup<T> {
  readonly control: BundledControl;
  /** In input order. */
  readonly rules: readonly T[];
}

export interface FrameworkGroup<T> {
  readonly framework: BundledFramework;
  /** In file order; only controls with at least one rule. */
  readonly controls: readonly ControlGroup<T>[];
}

/**
 * Groups `rules` by framework (index order; only the filter's framework when it
 * names one) and control (file order). A rule appears under every control that
 * names it; controls without rules and frameworks without controls are left
 * out. `unrelated` holds the rules under no control of a listed framework, and
 * is always empty when the filter names a framework.
 */
export function groupByFramework<T extends { readonly id: string }>(
  rules: readonly T[],
  filter: FrameworkFilter,
  index: FrameworkIndex,
): { groups: FrameworkGroup<T>[]; unrelated: T[] } {
  const frameworks = filter.kind === 'framework' ? [filter.framework] : index.frameworks;
  const listed = new Set<string>();
  const groups: FrameworkGroup<T>[] = [];
  for (const framework of frameworks) {
    const controls: ControlGroup<T>[] = [];
    for (const control of framework.controls) {
      const ids = new Set(control.ruleIds);
      const matched = rules.filter((rule) => ids.has(rule.id));
      if (matched.length === 0) continue;
      controls.push({ control, rules: matched });
      for (const rule of matched) listed.add(rule.id);
    }
    if (controls.length > 0) groups.push({ framework, controls });
  }
  const unrelated = filter.kind === 'framework' ? [] : rules.filter((rule) => !listed.has(rule.id));
  return { groups, unrelated };
}
