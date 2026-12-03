/**
 * Checks of prerelease placeholder pages (spec Part B, option a) in a built
 * site. Shared by site.test.ts (the real dist/, where the list is normally
 * empty, ruling C10) and prerelease-build.test.ts (a fixture build with a
 * non-empty list, so the page markup itself is exercised).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { crumbsForPrerelease, prereleaseDescription, prereleaseHeading, prereleaseNotice, prereleaseSourceUrl } from '../src/lib/text';
import type { PrereleaseRule } from '../src/lib/types';

const ORIGIN = 'https://www.sentriflow.com.au';

/** The sentence the 404 page adds for links a prerelease printed. */
export const PRERELEASE_404 = "If a SentriFlow prerelease printed this link, the rule's page arrives with the next release.";

function decode(text: string): string {
  return text
    .replace(/<[^>]+>/g, '')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function hrefsOf(html: string): string[] {
  return [...html.matchAll(/\shref="([^"]+)"/g)].map((m) => decode(m[1] ?? ''));
}

/** Every `<loc>` of the sitemap index and the sitemaps it names. */
function sitemapLocs(dist: string): string[] {
  const locs: string[] = [];
  for (const m of readFileSync(join(dist, 'sitemap-index.xml'), 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)) {
    const sub = (m[1] ?? '').slice(ORIGIN.length);
    for (const n of readFileSync(join(dist, sub), 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)) locs.push(n[1] ?? '');
  }
  return locs;
}

/**
 * What is wrong with the placeholder pages of `rules` in the site built at
 * `dist`, one line per problem; [] when every page is right.
 */
export function prereleaseProblems(dist: string, rules: readonly PrereleaseRule[]): string[] {
  if (rules.length === 0) return [];
  const problems: string[] = [];
  const sitemap = new Set(sitemapLocs(dist));
  const catalogue = new Set(hrefsOf(readFileSync(join(dist, 'rules', 'index.html'), 'utf8')));
  const json = JSON.parse(readFileSync(join(dist, 'rules', 'rules.json'), 'utf8')) as { rules: Array<{ id?: unknown }> };
  const listed = new Set(json.rules.map((r) => r.id));

  for (const rule of rules) {
    const path = `/rules/${rule.id}/`;
    const file = join(dist, 'rules', rule.id, 'index.html');
    const fail = (what: string): void => {
      problems.push(`${rule.id}: ${what}`);
    };
    if (!existsSync(file)) {
      fail('no page');
      continue;
    }
    const html = readFileSync(file, 'utf8');
    const text = decode(html);
    const hrefs = hrefsOf(html);

    if (!html.includes('<meta name="robots" content="noindex, follow">')) fail('not noindex, follow');
    const h1s = html.match(/<h1[\s>][\s\S]*?<\/h1>/g) ?? [];
    if (h1s.length !== 1) fail(`${h1s.length} H1 elements`);
    const h1 = decode(h1s[0] ?? '');
    if (!h1.includes(`${rule.id} (prerelease)`)) fail(`H1 "${h1}" lacks "${rule.id} (prerelease)"`);
    if (!h1.includes(prereleaseHeading(rule))) fail(`H1 "${h1}" lacks "${prereleaseHeading(rule)}"`);
    const title = decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
    if (title !== `${rule.id} (prerelease) | SentriFlow`) fail(`title "${title}"`);
    const description = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    if (description !== prereleaseDescription(rule)) fail(`description "${description}"`);
    if (!text.includes(prereleaseNotice(rule))) fail('no notice');
    if (!hrefs.includes(prereleaseSourceUrl(rule))) fail(`no link to ${prereleaseSourceUrl(rule)}`);
    if (!hrefs.includes('/rules/')) fail('no link to /rules/');
    // The header and footer link /play/ on every page; a playground button is a /play/? link.
    if (hrefs.some((h) => h.startsWith('/play/?'))) fail('links the playground');
    if (html.includes('false_result.yml') || text.includes('Report a false positive')) fail('has the false-positive form');
    const nav = html.match(/<nav class="crumbs"[^>]*>([\s\S]*?)<\/nav>/)?.[1] ?? '';
    const crumbs = [...nav.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? '').trim());
    const want = crumbsForPrerelease(rule).map((c) => c.label);
    if (crumbs.join(' / ') !== want.join(' / ')) fail(`breadcrumbs ${crumbs.join(' / ')}`);
    const image = html.match(/<meta property="og:image" content="([^"]*)"/)?.[1];
    if (image !== `${ORIGIN}/og/rules/${rule.id}.png`) fail(`og:image ${image ?? 'missing'}`);
    else if (!existsSync(join(dist, 'og', 'rules', `${rule.id}.png`))) fail('og image not built');

    if (sitemap.has(`${ORIGIN}${path}`)) fail('in the sitemap');
    if (catalogue.has(path)) fail('in the catalogue');
    if (listed.has(rule.id)) fail('in rules.json');
  }
  return problems;
}
