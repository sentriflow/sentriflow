/**
 * Checks of rule page sections, and of the "Related controls" section in
 * particular (plan 1C Task 11), in a built site. Shared by site.test.ts (the
 * real dist/, built while FRAMEWORKS_PUBLISHED is off, so no rule page has the
 * section) and frameworks-build.test.ts (a fixture build with published
 * frameworks, so the section's markup is exercised).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FRAMEWORK_BANNED, RELATED_CONTROLS_INTRO, frameworkRefLabel, relatedControls, relatedControlsDisclaimer } from '../src/lib/text';
import type { SiteData, SiteFramework, SiteRule } from '../src/lib/types';

/** The sections of a complete rule page, in order (site design 3.4; "Related controls" from §6.2, preflight B11). */
export const H2_ORDER = [
  'What it checks',
  'Why it matters',
  'A config that fails',
  'A config that passes',
  'How to fix it',
  'What it reports',
  'How often it fires',
  'Related controls',
  'How to suppress it',
  'Related rules',
];

/** An unfinished page leads with the fix, then what it reports, then whatever else it has (site design 3.4). */
export const ADOPT_ORDER = [
  'How to fix it',
  'What it reports',
  'What it checks',
  'Why it matters',
  'A config that fails',
  'A config that passes',
  'How often it fires',
  'Related controls',
  'How to suppress it',
  'Related rules',
];

/** The H2s a rule page must have, in order. `frameworks` decides which related controls are shown. */
export function expectedH2s(r: SiteRule, frameworks: SiteFramework[]): string[] {
  const present: Record<string, boolean> = {
    'What it checks': r.checks !== undefined,
    'Why it matters': r.why !== undefined,
    'A config that fails': r.examples !== undefined,
    'A config that passes': r.examples !== undefined,
    'How to fix it': true,
    'What it reports': !r.indexable && r.messages.length > 0,
    'How often it fires': true,
    'Related controls': relatedControls(r, frameworks).refs.length > 0,
    'How to suppress it': true,
    'Related rules': r.sameCheck.length > 0 || r.sameCategory.length > 0,
  };
  return (r.indexable ? H2_ORDER : ADOPT_ORDER).filter((h) => present[h]);
}

export function decode(text: string): string {
  return text
    .replace(/<[^>]+>/g, '')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

const squash = (text: string): string => text.replace(/\s+/g, ' ').trim();

/** The inner HTML of the first element matching `open` up to its closing tag (no nesting of the same tag inside). */
function between(html: string, open: RegExp, close: string): string {
  const m = open.exec(html);
  if (!m) return '';
  const start = m.index + m[0].length;
  const end = html.indexOf(close, start);
  return end < 0 ? '' : html.slice(start, end);
}

export function section(html: string, id: string): string {
  return between(html, new RegExp(`<section[^>]*aria-labelledby="${id}"[^>]*>`), '</section>');
}

/** The H2s of a rule page's article, as text. */
export function ruleH2s(html: string): string[] {
  const body = between(html, /<article class="rule-body"[^>]*>/, '</article>');
  return [...body.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => decode(m[1] ?? '').trim());
}

/** Counts, percentages or a reviewer: none belongs in the section (0022 §5, site design 3.6). */
const NOT_SHOWN = [/\b\d+ of \d+\b/, /\d\s?%/, /\breviewed by\b/i, /\bbadge\b/i];

/**
 * Every problem with the "Related controls" sections of the rule pages under
 * `dist`, for the site data `data` the build read; [] when there is none. A rule
 * with no refs of a published framework has no section and no framework link.
 */
export function relatedControlsProblems(dist: string, data: SiteData): string[] {
  const problems: string[] = [];
  for (const rule of data.rules) {
    const file = join(dist, 'rules', rule.id, 'index.html');
    if (!existsSync(file)) {
      problems.push(`${rule.id}: no page`);
      continue;
    }
    const html = readFileSync(file, 'utf8');
    const sec = section(html, 'controls');
    const { refs, checks, names } = relatedControls(rule, data.frameworks);
    const published = new Set(data.frameworks.filter((f) => f.published).map((f) => f.slug));
    for (const m of html.matchAll(/\shref="\/frameworks\/([^/"]+)\/?"/g)) {
      if (!published.has(m[1] ?? '')) problems.push(`${rule.id}: links /frameworks/${m[1] ?? ''}/, which is not published`);
    }
    // The index (the footer's "Frameworks") exists only while a framework is published.
    if (published.size === 0 && html.includes('href="/frameworks/"')) problems.push(`${rule.id}: links /frameworks/ with no framework published`);
    if (refs.length === 0) {
      if (sec !== '' || html.includes('Related controls')) problems.push(`${rule.id}: has a Related controls section without a published related control`);
      continue;
    }
    if (sec === '') {
      problems.push(`${rule.id}: no Related controls section`);
      continue;
    }
    const text = squash(decode(sec));
    const disclaimer = relatedControlsDisclaimer(names);
    if (!text.includes(RELATED_CONTROLS_INTRO)) problems.push(`${rule.id}: no intro sentence`);
    if (!text.includes(disclaimer)) problems.push(`${rule.id}: no disclaimer line`);

    const rows = [...sec.matchAll(/<tr data-framework="([^"]+)"[^>]*>([\s\S]*?)<\/tr>/g)];
    if (rows.length !== refs.length) problems.push(`${rule.id}: ${rows.length} rows for ${refs.length} related controls`);
    refs.forEach((ref, i) => {
      const row = rows[i];
      if (!row) return;
      const cells = squash(decode(row[2] ?? ''));
      const want = [frameworkRefLabel(ref), ref.controlId, ref.controlTitle, ref.note];
      if (row[1] !== ref.framework || want.some((w) => !cells.includes(squash(w)))) {
        problems.push(`${rule.id}: row ${i + 1} is "${cells}", expected ${ref.framework}: ${want.join(' | ')}`);
      }
      if (!(row[2] ?? '').includes(`href="/frameworks/${ref.framework}/"`)) problems.push(`${rule.id}: row ${i + 1} does not link /frameworks/${ref.framework}/`);
    });
    for (const c of checks) {
      if (!text.includes(`Checked against ${c.source.title} on ${c.date}.`)) problems.push(`${rule.id}: no "Checked against ${c.source.title} on ${c.date}."`);
      if (!sec.includes(`href="${c.source.url}"`)) problems.push(`${rule.id}: does not link ${c.source.url}`);
    }

    // Preflight C9: the full list, outside the intro's and the disclaimer's own negations.
    const rest = text.split(RELATED_CONTROLS_INTRO).join(' ').split(disclaimer).join(' ');
    const banned = FRAMEWORK_BANNED.exec(rest);
    if (banned) problems.push(`${rule.id}: uses "${banned[0]}" outside the intro and the disclaimer`);
    for (const p of NOT_SHOWN) {
      const hit = p.exec(text);
      if (hit) problems.push(`${rule.id}: shows "${hit[0]}"`);
    }
  }
  return problems;
}
