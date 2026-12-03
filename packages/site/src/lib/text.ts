/**
 * Text helpers for rule pages. Engine text is untrusted markup-wise (it holds
 * `<password>`, `&` and quotes), so everything is escaped first and only then
 * wrapped in `<p>` and `<code>`.
 */
import { escapeHtml } from './html';
import type { RemovedRule, SiteData, SiteRule, SiteVendor } from './types';

export type Crumb = { label: string; href?: string };

function paragraphs(text: string, inline: (escaped: string) => string): string {
  return text
    .split(/\n[ \t]*\n/)
    .map((p) => p.trim())
    .filter((p) => p !== '')
    .map((p) => `<p>${inline(escapeHtml(p))}</p>`)
    .join('');
}

/** Escape, blank line to `<p>`, `` `x` `` to `<code>`. */
export function renderParagraphs(text: string): string {
  return paragraphs(text, (s) => s.replace(/`([^`]+)`/g, '<code>$1</code>'));
}

/** As `renderParagraphs`, and `"quoted command"` to `<code>` (the engine's remediation style). */
export function renderRemediation(text: string): string {
  return paragraphs(text, (s) => s.replace(/`([^`]+)`|&quot;(.+?)&quot;/g, (_m, tick: string | undefined, quoted: string | undefined) => `<code>${tick ?? quoted ?? ''}</code>`));
}

/**
 * Which SentriFlow the engine output on the site comes from. A build from a
 * release tag names the release; a build from the checkout (no tag) names the
 * release it follows and its commit, so it never claims to be that release.
 */
export function engineLabel(build: Pick<SiteData['build'], 'version' | 'commit' | 'tag'>): string {
  return build.tag !== undefined
    ? `SentriFlow ${build.version}`
    : `a development build after SentriFlow ${build.version} (commit ${build.commit})`;
}

/** The rule's title, else the first sentence of its remediation. */
export function ruleHeading(rule: SiteRule): string {
  if (rule.title) return rule.title;
  const text = rule.remediation.trim();
  const m = /^(.+?)[.!?](?:\s|$)/s.exec(text);
  return (m?.[1] ?? text).trim();
}

function coversAll(rule: SiteRule, vendors: SiteVendor[]): boolean {
  return vendors.length > 0 && vendors.every((v) => rule.vendors.includes(v.id));
}

/** Breadcrumb trail: Rules / platform (or All platforms) / rule id (site design 2.3, ruling C1). */
export function crumbsForRule(rule: SiteRule, vendors: SiteVendor[]): Crumb[] {
  const crumbs: Crumb[] = [{ label: 'Rules', href: '/rules/' }];
  const first = rule.vendors[0];
  if (coversAll(rule, vendors) || first === undefined) {
    crumbs.push({ label: 'All platforms', href: '/vendors/' });
  } else {
    const v = vendors.find((x) => x.id === first);
    crumbs.push({ label: v?.name ?? first, href: `/vendors/${first}/` });
  }
  crumbs.push({ label: rule.id });
  return crumbs;
}

/**
 * Breadcrumb trail of a removed rule (ruling C7). A removed rule with vendor
 * `common` applied to every platform: "All platforms". It never looks `common`
 * up in the vendor list (the data layer's `getVendor` throws on it).
 */
export function crumbsForRemoved(rule: RemovedRule, vendors: SiteVendor[]): Crumb[] {
  const crumbs: Crumb[] = [{ label: 'Rules', href: '/rules/' }];
  if (rule.vendor === 'common') {
    crumbs.push({ label: 'All platforms', href: '/vendors/' });
  } else {
    const v = vendors.find((x) => x.id === rule.vendor);
    crumbs.push({ label: v?.shortName ?? rule.vendor, href: `/vendors/${rule.vendor}/` });
  }
  crumbs.push({ label: rule.id });
  return crumbs;
}

/** Meta description of a removed rule's page (ruling C2: 110 to 155 characters). */
export function removedDescription(rule: RemovedRule): string {
  return rule.replacedBy
    ? `${rule.id} was removed in SentriFlow ${rule.removedIn}. Why it went, the rule that replaces it, and what to do if your version still prints it.`
    : `${rule.id} was removed in SentriFlow ${rule.removedIn}. Why it went, and what to do if your version of the tool still prints this rule id.`;
}

/** Catalogue Platform column: "All platforms", the platform, or the first plus a count. */
export function platformLabel(rule: SiteRule, vendors: SiteVendor[]): string {
  if (coversAll(rule, vendors)) return 'All platforms';
  const name = (id: string): string => vendors.find((v) => v.id === id)?.shortName ?? id;
  const [first, ...rest] = rule.vendors;
  if (first === undefined) return '';
  return rest.length === 0 ? name(first) : `${name(first)} +${rest.length}`;
}

/** Names for JSON-rule template placeholders (a `failureMessage` holds `{nodeId}`). */
const PLACEHOLDERS: Record<string, string> = { nodeId: 'matching line' };

/**
 * An engine message, escaped. A JSON rule's message is a template: its
 * `{nodeId}` is filled in with the matching config line when the rule fires, so
 * it is shown as a marked placeholder ("<matching line>"), never as braces that
 * read like literal config.
 */
export function renderMessage(text: string): string {
  return escapeHtml(text).replace(/\{(\w+)\}/g, (_m, name: string) => `<em class="ph">&lt;${escapeHtml(PLACEHOLDERS[name] ?? name)}&gt;</em>`);
}

/** Platforms in prose: "all platforms", one platform, "A and B", or "A and N other platforms". */
export function platformsPhrase(rule: SiteRule, vendors: SiteVendor[], form: 'name' | 'shortName'): string {
  if (coversAll(rule, vendors)) return 'all platforms';
  const names = rule.vendors.map((id) => vendors.find((v) => v.id === id)?.[form] ?? id);
  const [first, second] = names;
  if (first === undefined) return 'all platforms';
  if (second === undefined) return first;
  if (names.length === 2) return `${first} and ${second}`;
  return `${first} and ${names.length - 1} other platforms`;
}

/** Ends the text with a full stop unless it already ends a sentence. */
export function asSentence(text: string): string {
  const t = text.trim();
  return /[.!?]$/.test(t) ? t : `${t}.`;
}

/**
 * Rule page meta description (site design 6.1; ruling C2: 110 to 155
 * characters). A page without examples does not promise them. Falls back to
 * short platform names when the full names make it too long.
 */
export function ruleDescription(rule: SiteRule, vendors: SiteVendor[]): string {
  const text = (platforms: string): string =>
    rule.examples
      ? `What ${rule.id} checks on ${platforms}, a config that fails with the exact finding, a config that passes, and how to fix or suppress it.`
      : `What ${rule.id} checks on ${platforms}, what it reports, and how to fix or suppress the finding. Example configs are still to come.`;
  const long = text(platformsPhrase(rule, vendors, 'name'));
  return long.length <= 155 ? long : text(platformsPhrase(rule, vendors, 'shortName'));
}

/**
 * Links rule ids in rendered text to their pages. Only ids in `ids` are
 * linked, never `self`, and never inside a tag or a `<code>` element.
 */
export function linkRuleIds(html: string, ids: ReadonlySet<string>, self?: string): string {
  return html
    .split(/(<code>[\s\S]*?<\/code>|<[^>]+>)/)
    .map((part) =>
      part.startsWith('<')
        ? part
        : part.replace(/\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d{3}\b/g, (id) =>
            ids.has(id) && id !== self ? `<a class="mono" href="/rules/${id}/">${id}</a>` : id,
          ),
    )
    .join('');
}

/** Lower-case, hyphen-separated slug of a category name: the `data-c` value and the `#f-cat` option value. */
export function categorySlug(category: string): string {
  return category.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

/** What a rule page still lacks, as the catalogue's tag words (they link to the adopt section). */
export function needsTags(rule: SiteRule): string[] {
  const tags: string[] = [];
  if (!rule.completeness.examples) tags.push('needs example');
  if (!rule.completeness.title || !rule.completeness.why) tags.push('needs explanation');
  return tags;
}

/** Escape, then `` `x` `` to `<code>`: one line of engine or data-file text, no paragraph wrapper. */
export function renderInline(text: string): string {
  return escapeHtml(text).replace(/`([^`]+)`/g, '<code>$1</code>');
}

/** "1 source", "7 sources". */
export function countOf(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/** A percentage as shown on the vendor pages: "100%", "98.1%". */
export function formatPct(n: number): string {
  return `${n}%`;
}

export const tierWord = (v: Pick<SiteVendor, 'tier'>): string => (v.tier === 'tier1' ? 'Tier 1' : 'Experimental');

/** The corpus caveat, shown next to every corpus number (site design 3.5). */
export const CORPUS_CAVEAT = 'These are public lab and example configurations, not production networks.';

/** Site design 3.5, verbatim: what each platform label means. */
export const TIER1_MEANS = 'Tier 1 means: at least 20 configs from at least 2 sources, 99% parse clean, 95% detected. The bar covers parsing and detection, not the accuracy of every rule.';
export const EXPERIMENTAL_MEANS = 'Experimental means the same engine and rules, but too few public configs to meet the Tier 1 bar. Expect parser gaps and false positives, and pass `--vendor` if auto-detection gets it wrong.';

/** Vendor page title (site design 6.1, ruling C3). */
export function vendorTitle(v: SiteVendor): string {
  return `${v.name} config linter: ${v.ruleCount} rules, ${tierWord(v)} | SentriFlow`;
}

/** Vendor page meta description (site design 6.1, ruling C2: 110 to 155 characters). */
export function vendorDescription(v: SiteVendor): string {
  return v.corpus
    ? `What SentriFlow checks in ${v.name} configs, how it did on ${countOf(v.corpus.deviceFiles, 'public device config')}, what it does not cover yet, and how to run it.`
    : `What SentriFlow checks in ${v.name} configs, what it does not cover yet, and how to run it. No public device configs have been tested yet.`;
}

/** The vendor's rules, grouped by category (alphabetical), each group sorted by id. */
export function rulesByCategory(rules: SiteRule[], vendorId: string): Array<{ category: string; rules: SiteRule[] }> {
  const groups = new Map<string, SiteRule[]>();
  for (const r of rules) {
    if (!r.vendors.includes(vendorId)) continue;
    const g = groups.get(r.category);
    if (g) g.push(r);
    else groups.set(r.category, [r]);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([category, rs]) => ({ category, rules: rs.sort((a, b) => (a.id < b.id ? -1 : 1)) }));
}

/** Rules that fired on the most of the vendor's public device configs: top `limit`, fired at least once, on at least `minFiles` applicable files. */
export function mostCommonFindings(rules: SiteRule[], vendorId: string, minFiles: number, limit = 5): SiteRule[] {
  const fired = (r: SiteRule): number => r.prevalence[vendorId]?.filesFired ?? 0;
  const applicable = (r: SiteRule): number => r.prevalence[vendorId]?.applicableFiles ?? 0;
  return rules
    .filter((r) => r.vendors.includes(vendorId) && fired(r) > 0 && applicable(r) >= minFiles)
    .sort((a, b) => fired(b) - fired(a) || (a.id < b.id ? -1 : 1))
    .slice(0, limit);
}
