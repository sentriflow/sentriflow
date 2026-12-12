/**
 * Text helpers for rule pages. Engine text is untrusted markup-wise (it holds
 * `<password>`, `&` and quotes), so everything is escaped first and only then
 * wrapped in `<p>` and `<code>`.
 */
import { escapeHtml } from './html';
import type { FrameworkRef, PrereleaseRule, RemovedRule, SiteBenchmark, SiteData, SiteFramework, SiteFrameworkControl, SiteRule, SiteVendor, Source } from './types';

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

/** Curated checks support standalone level-three headings and simple bullet lists. */
export function renderRuleChecks(text: string): string {
  return text.split(/\r?\n[ \t]*\r?\n/).map((block) => {
    const content = block.trim();
    if (content === '') return '';

    const heading = /^### ([^\r\n]+)$/.exec(content)?.[1];
    if (heading) return `<h3>${renderInline(heading)}</h3>`;

    const lines = content.split(/\r?\n/);
    if (lines.every((line) => /^- \S/.test(line))) {
      return `<ul>${lines.map((line) => `<li>${renderInline(line.slice(2))}</li>`).join('')}</ul>`;
    }

    return `<p>${renderInline(content)}</p>`;
  }).join('');
}

/**
 * A quoted span in a remediation that reads as a command: it starts with a
 * lower-case word, a digit, a `/` or a `<placeholder>` ("transport input ssh",
 * "0", "/export", "<name>"). Quoted prose and values ("ALL", "WAN - ISP
 * Uplink") stay text. Runs on escaped text, so `<` is `&lt;`.
 */
const COMMAND_LIKE = /^(?:[a-z0-9/]|&lt;)/;

/** As `renderParagraphs`, and a `"quoted command"` to `<code>` (the engine's remediation style). */
export function renderRemediation(text: string): string {
  return paragraphs(text, (s) =>
    s.replace(/`([^`]+)`|&quot;(.+?)&quot;/g, (m, tick: string | undefined, quoted: string | undefined) => {
      if (tick !== undefined) return `<code>${tick}</code>`;
      return quoted !== undefined && COMMAND_LIKE.test(quoted) ? `<code>${quoted}</code>` : m;
    }),
  );
}

const COMMIT_URL = 'https://github.com/sentriflow/sentriflow/commit/';

/**
 * Links bare commit hashes (7 to 40 hex digits with at least one letter and
 * one digit) in rendered text to the commit on GitHub. Never inside a tag, a
 * link or a `<code>` element.
 */
export function linkCommits(html: string): string {
  return html
    .split(/(<code>[\s\S]*?<\/code>|<a\b[\s\S]*?<\/a>|<[^>]+>)/)
    .map((part) =>
      part.startsWith('<')
        ? part
        : part.replace(/\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,40}\b/g, (sha) => `<a class="ext mono" href="${COMMIT_URL}${sha}">${sha}</a>`),
    )
    .join('');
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

/**
 * The short form of the same label, for the footer and the About page: "v<version>"
 * with a release tag, else "a development build after v<version> (<commit>)".
 */
export function buildLabel(build: Pick<SiteData['build'], 'version' | 'commit' | 'tag'>): string {
  return build.tag !== undefined ? `v${build.version}` : `a development build after v${build.version} (${build.commit})`;
}

/**
 * The catalogue's meta description (ruling C2: 110 to 155 characters). A
 * development build names itself with `buildLabel`; the longest wording that
 * fits is used.
 */
export function catalogueDescription(build: Pick<SiteData['build'], 'version' | 'commit' | 'tag'>, ruleCount: number, platformCount: number): string {
  const rules = countOf(ruleCount, 'rule');
  const platforms = countOf(platformCount, 'network platform');
  const candidates =
    build.tag !== undefined
      ? [`The ${rules} SentriFlow ${build.version} checks, for ${platforms}. Filter by platform, severity or category; every rule has its own page.`]
      : [
          `The ${rules} of ${buildLabel(build)}, for ${platforms}. Filter by platform, severity or category; every rule has its own page.`,
          `The ${rules} of ${buildLabel(build)}, for ${platforms}. Filter by platform, severity or category.`,
          `The ${rules} of ${buildLabel(build)}, for ${platforms}.`,
        ];
  return candidates.find((d) => d.length >= 110 && d.length <= 155) ?? candidates.find((d) => d.length <= 155) ?? candidates[candidates.length - 1] ?? '';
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

/** The version an upcoming placeholder is planned for; an upcoming record without one is a data error. */
function plannedFor(rule: PrereleaseRule): string {
  if (rule.arrivesIn === undefined) throw new Error(`${rule.id} is upcoming but has no arrivesIn`);
  return rule.arrivesIn;
}

/** Meta description of a prerelease placeholder page (ruling C2: 110 to 155 characters). */
export function prereleaseDescription(rule: PrereleaseRule): string {
  return rule.status === 'upcoming'
    ? `${rule.id} is in SentriFlow ${rule.prerelease}, a prerelease. Its page, with examples and the fix, is published with release ${plannedFor(rule)}.`
    : `${rule.id} was in SentriFlow ${rule.prerelease}, a prerelease, and is in no release. If your tool prints it, update to the latest release.`;
}

/** The notice on a prerelease placeholder page. */
export function prereleaseNotice(rule: PrereleaseRule): string {
  return rule.status === 'upcoming'
    ? `This rule is in SentriFlow ${rule.prerelease}, a prerelease, and is planned for ${plannedFor(rule)}. Its page is published with that release.`
    : `This rule was in SentriFlow ${rule.prerelease}, a prerelease, and is not in any release.`;
}

/** The rule's source on GitHub at the prerelease tag. */
export function prereleaseSourceUrl(rule: PrereleaseRule): string {
  return `https://github.com/sentriflow/sentriflow/blob/${rule.tag}/${rule.source.path}#L${rule.source.line}`;
}

/** The heading of a prerelease placeholder page and its share image. */
export function prereleaseHeading(rule: PrereleaseRule): string {
  return rule.status === 'upcoming' ? `Planned for SentriFlow ${plannedFor(rule)}` : 'Prerelease only';
}

/** Breadcrumb trail of a prerelease placeholder: Rules / id (the vendor is unknown without the prerelease engine). */
export function crumbsForPrerelease(rule: PrereleaseRule): Crumb[] {
  return [{ label: 'Rules', href: '/rules/' }, { label: rule.id }];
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
 * short platform names, then to a platform count, when the names make it too long.
 */
export function ruleDescription(rule: SiteRule, vendors: SiteVendor[]): string {
  const text = (platforms: string): string =>
    rule.examples
      ? `What ${rule.id} checks on ${platforms}, a config that fails with the exact finding, a config that passes, and how to fix or suppress it.`
      : `What ${rule.id} checks on ${platforms}, what it reports, and how to fix or suppress the finding. Example configs are still to come.`;
  const long = text(platformsPhrase(rule, vendors, 'name'));
  if (long.length <= 155) return long;
  const short = text(platformsPhrase(rule, vendors, 'shortName'));
  return short.length <= 155 ? short : text(`${rule.vendors.length} platforms`);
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

/**
 * Words that never appear in framework mapping data (control titles, notes), nor on pages
 * outside the disclaimer's negations (decision 0022 §5, 0021 §6). The mapping loader
 * (scripts/site-data/frameworks.ts) and the page tests share this one pattern.
 */
export const FRAMEWORK_BANNED = /\b(compliant|compliance|coverage|covers|certified|audit-ready|satisfies)\b/i;

const ASSESSOR = 'Your assessor decides what applies to your environment.';

/**
 * The framework disclaimer, verbatim (0022 §5, plan 1C Global Constraints): first
 * after every framework page H1, and again in one line under the table. It names
 * the framework's units by its own noun ("subcategories" for NIST CSF), not "requirements".
 */
export function frameworkDisclaimer(f: Pick<SiteFramework, 'slug' | 'name' | 'version'>): string {
  return `SentriFlow does not assess or certify compliance with ${frameworkLabel(f)}. The rules below check device settings that relate to the listed ${controlNoun(f).many}. Passing them is not evidence of compliance, and failing one does not by itself mean non-compliance. ${ASSESSOR}`;
}

/** The first line of a rule page's "Related controls" section. */
export const RELATED_CONTROLS_INTRO = 'This rule checks a setting related to these controls. Passing it is not evidence of compliance.';

/**
 * The one-line disclaimer under a rule page's "Related controls": the framework
 * disclaimer for one rule, without repeating what the intro already says.
 */
export function relatedControlsDisclaimer(names: readonly string[]): string {
  return `SentriFlow does not assess or certify compliance with ${joinList(names, 'or')}. Failing this rule does not by itself mean non-compliance. ${ASSESSOR}`;
}

/** "A", "A or B", "A, B or C" (with `and` likewise). */
function joinList(items: readonly string[], word: 'and' | 'or'): string {
  return items.length <= 1 ? (items[0] ?? '') : `${items.slice(0, -1).join(', ')} ${word} ${items[items.length - 1] ?? ''}`;
}

/** "NIST Cybersecurity Framework 2.0", "PCI DSS v4.0.1"; a CIS ref names its benchmark, version and level. */
export function frameworkRefLabel(ref: FrameworkRef): string {
  const label = `${ref.benchmark ?? ref.frameworkName} ${ref.version}`;
  return ref.level === undefined ? label : `${label}, Level ${ref.level}`;
}

/**
 * What a rule page's "Related controls" shows: the refs of published frameworks
 * only (preflight A7, C12), one "Checked against" per source and date, and the
 * framework labels for the disclaimer (name and version, as frameworkLabel gives
 * them: "NIST Cybersecurity Framework 2.0"), each in order of first appearance.
 */
export function relatedControls(rule: SiteRule, frameworks: SiteFramework[]): { refs: FrameworkRef[]; checks: Array<{ source: Source; date: string }>; names: string[] } {
  const published = new Map(frameworks.filter((f) => f.published).map((f) => [f.slug, f]));
  const refs = rule.frameworks.filter((r) => published.has(r.framework));
  const checks = uniqueChecks(refs.map((r) => ({ source: r.checkedAgainst, date: r.date })));
  const label = (r: FrameworkRef): string => {
    const f = published.get(r.framework);
    return f === undefined ? r.frameworkName : frameworkLabel(f);
  };
  return { refs, checks, names: [...new Set(refs.map(label))] };
}

/** One entry per source and date, in order of first appearance. */
function uniqueChecks(checks: Array<{ source: Source; date: string }>): Array<{ source: Source; date: string }> {
  const seen = new Map<string, { source: Source; date: string }>();
  for (const c of checks) {
    const key = `${c.source.url} ${c.date}`;
    if (!seen.has(key)) seen.set(key, c);
  }
  return [...seen.values()];
}

// ---------- Framework pages (/frameworks/, /frameworks/<slug>/; site design 3.6, plan 1C Task 12) ----------

/** What a framework calls its controls, by slug: the table's first column and the index sentence. */
const CONTROL_NOUN: Record<string, { one: string; many: string }> = {
  'nist-csf': { one: 'Subcategory', many: 'subcategories' },
  'pci-dss': { one: 'Requirement', many: 'requirements' },
  cis: { one: 'Recommendation', many: 'recommendations' },
};
const controlNoun = (f: Pick<SiteFramework, 'slug'>): { one: string; many: string } => CONTROL_NOUN[f.slug] ?? { one: 'Control', many: 'controls' };

/** "NIST Cybersecurity Framework 2.0", "PCI DSS v4.0.1"; "CIS Benchmarks", whose versions are per benchmark. */
export function frameworkLabel(f: Pick<SiteFramework, 'name' | 'version'>): string {
  return f.version === undefined ? f.name : `${f.name} ${f.version}`;
}

/** The H1 and the title of a framework page (0022 §5: "related SentriFlow rules", never a claim). */
export function frameworkHeading(f: Pick<SiteFramework, 'name' | 'version'>): string {
  return `${frameworkLabel(f)}: related SentriFlow rules`;
}

/** Meta description (site design 6.1, "with notes"); its only banned word is in the negation. */
export function frameworkDescription(f: Pick<SiteFramework, 'slug' | 'name' | 'version'>): string {
  const controls = `${frameworkLabel(f).replace(/ Benchmarks$/, ' Benchmark')} ${controlNoun(f).many}`;
  return `Rules that check device settings related to ${controls}, with notes. SentriFlow does not assess or certify compliance.`;
}

export const FRAMEWORKS_INDEX_TITLE = 'Frameworks: related SentriFlow rules';
export const FRAMEWORKS_INDEX_DESCRIPTION =
  'Framework controls related to the device settings that SentriFlow rules check, with notes. SentriFlow does not assess or certify compliance.';

/** The heading of a framework table's first column: "Subcategory", "Requirement", "Recommendation". */
export function frameworkColumn(f: Pick<SiteFramework, 'slug'>): string {
  return controlNoun(f).one;
}

/** The "How these were chosen" paragraph (0022 §3; "checked against", never a reviewer's name). */
export function howMappingsWereChosen(f: Pick<SiteFramework, 'slug' | 'source'>): string {
  const from = f.source?.title ?? 'the public recommendation listing of its benchmark';
  const { one, many } = controlNoun(f);
  return (
    `Each mapping was drafted from ${from} and checked against it by a separate automated pass; an independent automated review then checked a sample. ` +
    `A rule is listed only where the setting it checks is directly named by, or is a common way to meet, the ${one.toLowerCase()}. ` +
    `${many.charAt(0).toUpperCase()}${many.slice(1)} that are only about process, people or documentation have no rules and are not listed.`
  );
}

/** The framework page's second H2: "Related rules by subcategory" (the framework's own noun). */
export function frameworkRowsHeading(f: Pick<SiteFramework, 'slug'>): string {
  return `Related rules by ${controlNoun(f).one.toLowerCase()}`;
}

/** The framework page's "What this page cannot tell you" item on units that are not device settings. */
export function frameworkNotSettings(f: Pick<SiteFramework, 'slug'>): string {
  return `Anything about ${controlNoun(f).many} that are not device settings.`;
}

/** The sources the controls' rules were checked against, one per source and date. */
export function frameworkChecks(controls: readonly SiteFrameworkControl[]): Array<{ source: Source; date: string }> {
  return uniqueChecks(controls.flatMap((c) => c.rules.map((m) => ({ source: m.checked.against, date: m.checked.date }))));
}

/** CIS: the controls of each benchmark, in declaration and file order, without empty groups. Others: one group. */
export function frameworkGroups(f: Pick<SiteFramework, 'benchmarks' | 'controls'>): Array<{ benchmark?: SiteBenchmark; controls: SiteFrameworkControl[] }> {
  if (f.benchmarks === undefined) return [{ controls: f.controls }];
  return f.benchmarks
    .map((benchmark) => ({ benchmark, controls: f.controls.filter((c) => c.benchmark === benchmark.id) }))
    .filter((g) => g.controls.length > 0);
}

/** CIS: the level of the benchmark listing a control was checked against. */
export function frameworkControlLevel(c: SiteFrameworkControl, benchmark: SiteBenchmark | undefined): 1 | 2 | undefined {
  const url = c.rules[0]?.checked.against.url;
  return benchmark?.listings.find((l) => l.url === url)?.level;
}

/**
 * A note on the control titles, where they are not the source's own words. PCI DSS
 * titles are our short labels, not quotes (SDD ruling C5).
 */
export function frameworkTitleNote(f: Pick<SiteFramework, 'slug'>): string | undefined {
  return f.slug === 'pci-dss' ? "The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS." : undefined;
}

/** The index's one sentence for a framework; no counts (0022 §5). CIS names the platforms of its benchmarks. */
export function frameworkSummary(f: Pick<SiteFramework, 'slug' | 'benchmarks' | 'controls'>, vendors: readonly SiteVendor[]): string {
  const many = controlNoun(f).many;
  let scope = '';
  if (f.benchmarks !== undefined) {
    const ids = new Set(frameworkGroups(f).flatMap((g) => g.benchmark?.vendors ?? []));
    const names = vendors.filter((v) => ids.has(v.id)).map((v) => v.shortName);
    scope = ` of the benchmarks for ${joinList(names, 'and')}`;
  }
  return `${many.charAt(0).toUpperCase()}${many.slice(1)}${scope} that a device setting relates to, each with the SentriFlow rules that check that setting.`;
}

/**
 * The framework disclaimer on the index, naming every published framework. The
 * index lists no rules and no controls, so its second sentence points at the
 * framework pages; the other sentences are those of frameworkDisclaimer (0025).
 * The units are named by the frameworks' own noun when they share one, else "controls".
 */
export function frameworksDisclaimer(frameworks: ReadonlyArray<Pick<SiteFramework, 'slug' | 'name' | 'version'>>): string {
  const names = joinList(frameworks.map(frameworkLabel), 'or');
  const nouns = new Set(frameworks.map((f) => controlNoun(f).many));
  const units = nouns.size === 1 ? [...nouns][0] ?? 'controls' : 'controls';
  return `SentriFlow does not assess or certify compliance with ${names}. The rules on these pages check device settings that relate to the ${units} listed there. Passing them is not evidence of compliance, and failing one does not by itself mean non-compliance. ${ASSESSOR}`;
}

/**
 * The Tier 1 bar (decision 0013). The corpus analysis holds the same bar
 * (scripts/corpus/analyze.ts TIER1_BAR); tests/site-data/vendors.test.ts keeps them equal.
 */
export const TIER1_BAR = { minFiles: 20, minSources: 2, parseCleanPct: 99, detectedPct: 95 } as const;

/** Site design 3.5, verbatim: what each platform label means. */
export const TIER1_MEANS = `Tier 1 means: at least ${TIER1_BAR.minFiles} configs from at least ${TIER1_BAR.minSources} sources, ${TIER1_BAR.parseCleanPct}% parse clean, ${TIER1_BAR.detectedPct}% detected. The bar covers parsing and detection, not the accuracy of every rule.`;
export const EXPERIMENTAL_MEANS = 'Experimental means the same engine and rules, but too few public configs to meet the Tier 1 bar. Expect parser gaps and false positives, and pass `--vendor` if auto-detection gets it wrong.';

/**
 * Why one Experimental platform misses the Tier 1 bar, from its corpus numbers
 * (review I8). EXPERIMENTAL_MEANS is the site design's text for every
 * Experimental platform; this line says which part of the bar this one misses
 * (for SR OS that is parsing, not the number of configs). No rate is given
 * below `minFilesForRate` files, as on the rest of the page.
 */
export function experimentalReason(v: SiteVendor, minFilesForRate: number): string {
  const c = v.corpus;
  const lead = `Why ${v.shortName} is Experimental:`;
  if (!c) return `${lead} no public device configs have been tested yet.`;
  const misses: string[] = [];
  if (c.deviceFiles < TIER1_BAR.minFiles) misses.push(`${countOf(c.deviceFiles, 'public device config')} (the bar is ${TIER1_BAR.minFiles})`);
  if (c.sources < TIER1_BAR.minSources) misses.push(`${countOf(c.sources, 'source')} (the bar is ${TIER1_BAR.minSources})`);
  if (c.deviceFiles >= minFilesForRate) {
    if (c.parseCleanPct < TIER1_BAR.parseCleanPct) {
      misses.push(`${formatPct(c.parseCleanPct)} of its public device configs parsed without a parser warning (the bar is ${TIER1_BAR.parseCleanPct}%)`);
    }
    if (c.detectedPct < TIER1_BAR.detectedPct) misses.push(`${formatPct(c.detectedPct)} detected as the right platform (the bar is ${TIER1_BAR.detectedPct}%)`);
  }
  if (misses.length === 0) return `${lead} its corpus numbers now meet the bar; the label changes when the platform is reviewed.`;
  return `${lead} ${misses.join('; ')}.`;
}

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

type Prevalence = SiteRule['prevalence'][string];

/**
 * The platforms "How often it fires" names (site design 3.4, review Minor 1).
 *
 * - A rule for every platform (`coversAll`) is shown only where it fired at
 *   least once: such a rule's code often judges only some platforms, and
 *   "0 of 314 Junos configs" would claim a check that never ran.
 *   `neverFired` is true when it fired nowhere. When the summary has no
 *   entry for the rule at all, the corpus run predates it, and the rule is
 *   treated as one for some platforms.
 * - A rule for some platforms shows each of them; one with no applicable
 *   files is left out while another platform is shown.
 *
 * `rates`: at least `minFilesForRate` applicable files. `notRun`: no summary
 * entry although the platform has enough device files (the corpus run
 * predates the rule). `few`: the rest.
 */
export function prevalenceRows(
  rule: SiteRule,
  vendors: SiteVendor[],
  minFilesForRate: number,
): { rates: Array<{ vendor: SiteVendor; p: Prevalence }>; few: SiteVendor[]; notRun: SiteVendor[]; neverFired: boolean } {
  let entries = rule.vendors.flatMap((id) => {
    const vendor = vendors.find((v) => v.id === id);
    return vendor ? [{ vendor, p: rule.prevalence[id] }] : [];
  });
  // A summary with no entry at all for the rule means the corpus run predates it (notRun below).
  const common = coversAll(rule, vendors) && Object.keys(rule.prevalence).length > 0;
  if (common) entries = entries.filter((e) => (e.p?.filesFired ?? 0) > 0);
  const withFiles = entries.filter((e) => e.p === undefined || e.p.applicableFiles > 0);
  const shown = withFiles.length > 0 ? withFiles : entries;
  const rates = shown.flatMap((e) => (e.p && e.p.applicableFiles >= minFilesForRate ? [{ vendor: e.vendor, p: e.p }] : []));
  const notRun = shown.filter((e) => e.p === undefined && (e.vendor.corpus?.deviceFiles ?? 0) >= minFilesForRate);
  const few = shown.filter((e) => !rates.some((r) => r.vendor === e.vendor) && !notRun.includes(e));
  return { rates, few: few.map((e) => e.vendor), notRun: notRun.map((e) => e.vendor), neverFired: common && entries.length === 0 };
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
