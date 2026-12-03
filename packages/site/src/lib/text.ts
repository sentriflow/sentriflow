/**
 * Text helpers for rule pages. Engine text is untrusted markup-wise (it holds
 * `<password>`, `&` and quotes), so everything is escaped first and only then
 * wrapped in `<p>` and `<code>`.
 */
import { escapeHtml } from './html';
import type { SiteRule, SiteVendor } from './types';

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

/** Catalogue Platform column: "All platforms", the platform, or the first plus a count. */
export function platformLabel(rule: SiteRule, vendors: SiteVendor[]): string {
  if (coversAll(rule, vendors)) return 'All platforms';
  const name = (id: string): string => vendors.find((v) => v.id === id)?.shortName ?? id;
  const [first, ...rest] = rule.vendors;
  if (first === undefined) return '';
  return rest.length === 0 ? name(first) : `${name(first)} +${rest.length}`;
}
