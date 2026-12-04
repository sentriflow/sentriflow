/**
 * Checks of the framework pages (/frameworks/ and /frameworks/<slug>/, plan 1C
 * Task 12, site design 3.6, decision 0022 §5) in a built site, for the site
 * data the build read. What is expected follows `frameworks[].published`: a
 * published framework has a page, linked from the index; an unpublished one has
 * none; with none published there is no /frameworks/ at all, no footer link and
 * no sitemap entry. Shared by site.test.ts (the real dist/) and
 * frameworks-build.test.ts (a fixture build in the other flag state).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isShallowRepository } from '../src/lib/page-dates.mjs';
import {
  FRAMEWORK_BANNED, FRAMEWORKS_INDEX_DESCRIPTION, FRAMEWORKS_INDEX_TITLE, frameworkChecks, frameworkColumn, frameworkControlLevel, frameworkDescription,
  frameworkDisclaimer, frameworkGroups, frameworkNotSettings, frameworkRowsHeading, frameworkHeading, frameworkLabel, frameworkSummary, frameworkTitleNote, frameworksDisclaimer, howMappingsWereChosen,
  platformsPhrase,
} from '../src/lib/text';
import type { SiteData, SiteFramework } from '../src/lib/types';
import { ORIGIN, sitemapEntries } from './dist-checks';
import { decode } from './related-controls';

/** The three sections of a framework page, in order (site design 6.2); the second names the framework's own unit. */
const frameworkH2 = (f: SiteFramework): string[] => ['How these were chosen', frameworkRowsHeading(f), 'What this page cannot tell you'];

/** The mapping files, at main on GitHub. */
const MAPPING_FILES = 'packages/rules-default/content/frameworks';
const mappingUrl = (slug: string): string => `https://github.com/sentriflow/sentriflow/blob/main/${MAPPING_FILES}/${slug}.yaml`;

/** Counts, percentages, a reviewer, a badge or a download: none belongs on these pages (0022 §5, site design 3.6). */
const NOT_SHOWN: Array<[RegExp, string]> = [
  [/\b\d+ of \d+\b/, '"n of m"'],
  [/%/, 'a % sign'],
  [/\breviewed by\b/i, '"reviewed by"'],
  [/\bbadge\b/i, '"badge"'],
];

const squash = (text: string): string => text.replace(/\s+/g, ' ').trim();

/** Text of markup with each tag read as a space, so adjacent cells and spans never run together. */
const textOf = (html: string): string => squash(decode(html.replace(/<[^>]+>/g, ' ')));

/** The text of `html` with code and preformatted blocks removed (config text is not prose). */
const prose = (html: string): string => textOf(html.replace(/<pre\b[\s\S]*?<\/pre>/g, ' ').replace(/<code\b[\s\S]*?<\/code>/g, ' '));

const mainOf = (html: string): string => /<main id="main">([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';

/** The newest commit date of a mapping file, else the release date (preflight D5; never from a shallow clone). */
function frameworkLastmod(repo: string, slug: string, releaseDate: string): string {
  if (isShallowRepository(repo)) return releaseDate;
  const git = Bun.spawnSync(['git', 'log', '-1', '--format=%cs', '--', `${MAPPING_FILES}/${slug}.yaml`], { cwd: repo, stdout: 'pipe', stderr: 'pipe' });
  const date = git.exitCode === 0 ? git.stdout.toString().trim() : '';
  return date || releaseDate;
}

/** Problems shared by the index and the framework pages: title, description, H1, the disclaimer first, wording. */
function pageProblems(page: string, html: string, title: string, description: string, h1: string, disclaimer: string, disclaimers: number): string[] {
  const problems: string[] = [];
  const main = mainOf(html);
  if (main === '') return [`${page}: no <main>`];
  const got = (re: RegExp): string => decode(re.exec(html)?.[1] ?? '');
  if (got(/<title>([\s\S]*?)<\/title>/) !== title) problems.push(`${page}: title "${got(/<title>([\s\S]*?)<\/title>/)}", expected "${title}"`);
  const desc = got(/<meta name="description" content="([^"]*)">/);
  if (desc !== description) problems.push(`${page}: description "${desc}", expected "${description}"`);
  // Preflight C10: the description negates compliance once, and says nothing else of the kind.
  if (FRAMEWORK_BANNED.test(desc.replace('does not assess or certify compliance', ''))) problems.push(`${page}: description uses a banned word outside its negation`);
  const h1s = [...main.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/g)].map((m) => textOf(m[1] ?? ''));
  if (h1s.length !== 1 || h1s[0] !== h1) problems.push(`${page}: H1 ${JSON.stringify(h1s)}, expected "${h1}"`);

  // The disclaimer box is the first thing after the H1, and holds nothing but the disclaimer.
  const after = main.slice(main.indexOf('</h1>') + '</h1>'.length);
  if (!/^\s*<div class="callout callout-note" role="note">/.test(after)) problems.push(`${page}: the element after the H1 is not the disclaimer box`);
  const box = textOf(after.slice(0, after.search(/<h2\b|<ul\b/)));
  if (box !== `Note ${disclaimer}`) problems.push(`${page}: the box after the H1 says "${box}"`);

  const text = prose(main);
  const n = text.split(disclaimer).length - 1;
  if (n !== disclaimers) problems.push(`${page}: the disclaimer appears ${n} times, expected ${disclaimers}`);
  // Preflight C10: <main> without the disclaimer; the footer and meta are checked elsewhere.
  const banned = FRAMEWORK_BANNED.exec(text.split(disclaimer).join(' '));
  if (banned) problems.push(`${page}: uses "${banned[0]}" outside the disclaimer`);
  for (const [re, what] of NOT_SHOWN) if (re.test(text)) problems.push(`${page}: shows ${what}`);
  if (/<a\b[^>]*\sdownload\b/.test(main) || [...main.matchAll(/<a\b[^>]*>([\s\S]*?)<\/a>/g)].some((m) => /download|report/i.test(decode(m[1] ?? '')))) {
    problems.push(`${page}: offers a download`);
  }
  return problems;
}

function breadcrumbProblems(page: string, html: string, label: string): string[] {
  const crumbs = textOf(/<nav class="crumbs" aria-label="Breadcrumb">([\s\S]*?)<\/nav>/.exec(html)?.[1] ?? '');
  const problems = crumbs === `Frameworks ${label}` ? [] : [`${page}: breadcrumb "${crumbs}"`];
  if (!/<nav class="crumbs"[^>]*><ol><li><a href="\/frameworks\/">Frameworks<\/a>/.test(html)) problems.push(`${page}: breadcrumb does not link /frameworks/`);
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1] ?? 'null') as { '@type'?: string; itemListElement?: Array<{ name: string; item?: string }> });
  const list = ld.find((b) => b['@type'] === 'BreadcrumbList')?.itemListElement ?? [];
  const want = [{ name: 'Frameworks', item: `${ORIGIN}/frameworks/` }, { name: label, item: `${ORIGIN}${page}` }];
  if (JSON.stringify(list.map((i) => ({ name: i.name, item: i.item }))) !== JSON.stringify(want)) problems.push(`${page}: BreadcrumbList ${JSON.stringify(list)}`);
  return problems;
}

function frameworkPageProblems(html: string, f: SiteFramework, data: SiteData): string[] {
  const page = `/frameworks/${f.slug}/`;
  const label = frameworkLabel(f);
  const disclaimer = frameworkDisclaimer(f);
  const heading = frameworkHeading(f);
  const problems = [...pageProblems(page, html, heading, frameworkDescription(f), heading, disclaimer, 2), ...breadcrumbProblems(page, html, label)];
  const main = mainOf(html);

  const h2s = [...main.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => textOf(m[1] ?? ''));
  if (JSON.stringify(h2s) !== JSON.stringify(frameworkH2(f))) problems.push(`${page}: H2s ${JSON.stringify(h2s)}`);

  const limits = /<section aria-labelledby="limits">([\s\S]*?)<\/section>/.exec(main)?.[1] ?? '';
  if (!prose(limits).includes(frameworkNotSettings(f))) problems.push(`${page}: "What this page cannot tell you" lacks "${frameworkNotSettings(f)}"`);

  const chosen = /<section aria-labelledby="chosen">([\s\S]*?)<\/section>/.exec(main)?.[1] ?? '';
  const chosenText = prose(chosen);
  if (!chosenText.includes(howMappingsWereChosen(f))) problems.push(`${page}: "How these were chosen" lacks its paragraph`);
  if (!new RegExp(`<a class="ext" href="${mappingUrl(f.slug)}">The mapping data file</a>`).test(chosen)) problems.push(`${page}: no link to the mapping data file`);

  const byReq = /<section aria-labelledby="by-requirement">([\s\S]*?)<\/section>/.exec(main)?.[1] ?? '';
  const note = frameworkTitleNote(f);
  if (note !== undefined && !prose(byReq).includes(note)) problems.push(`${page}: no note on the control titles`);
  // The one-line disclaimer sits directly under the (last) table.
  const under = [...byReq.matchAll(/<\/table>\s*<\/div>\s*<p[^>]*>([\s\S]*?)<\/p>/g)];
  if (textOf(under[under.length - 1]?.[1] ?? '') !== disclaimer) problems.push(`${page}: the disclaimer is not the line under the table`);

  // "Checked against <source>": with the source for a framework that has one, under each benchmark for a benchmark framework.
  const groups = frameworkGroups(f);
  const checkedIn = (scope: string, controls: SiteFramework['controls'], where: string): void => {
    for (const c of frameworkChecks(controls)) {
      if (!prose(scope).includes(`Checked against ${c.source.title} on ${c.date}.`) || !scope.includes(`href="${c.source.url}"`)) {
        problems.push(`${page}: ${where} lacks "Checked against ${c.source.title} on ${c.date}." with its link`);
      }
    }
  };
  if (f.benchmarks === undefined) checkedIn(chosen, f.controls, '"How these were chosen"');

  // Rows: one <tbody> per control, in file order (CIS: grouped by benchmark), one row per rule, never empty.
  const bodies = [...byReq.matchAll(/<tbody data-control="([^"]+)"(?: data-benchmark="([^"]+)")?>([\s\S]*?)<\/tbody>/g)];
  const want = groups.flatMap((g) => g.controls.map((c) => ({ c, b: g.benchmark })));
  if (bodies.map((m) => m[1]).join(' ') !== want.map((w) => w.c.id).join(' ')) problems.push(`${page}: controls ${bodies.map((m) => m[1]).join(' ')}, expected ${want.map((w) => w.c.id).join(' ')}`);
  if (want.map((w) => w.c.id).join(' ') !== f.controls.map((c) => c.id).join(' ')) problems.push(`${page}: page order differs from the file order`);
  want.forEach(({ c, b }, i) => {
    const body = bodies[i];
    if (!body) return;
    if ((body[2] ?? undefined) !== b?.id) problems.push(`${page}: ${c.id} has benchmark ${body[2] ?? 'none'}, expected ${b?.id ?? 'none'}`);
    const rows = [...(body[3] ?? '').matchAll(/<tr data-rule="([^"]+)">([\s\S]*?)<\/tr>/g)];
    if (c.rules.length === 0 || rows.length !== c.rules.length) problems.push(`${page}: ${c.id} has ${rows.length} rows for ${c.rules.length} rules`);
    const head = textOf(rows[0]?.[2] ?? '');
    const level = frameworkControlLevel(c, b);
    const id = level === undefined ? c.id : `${c.id} Level ${level}`;
    if (!head.startsWith(`${id} ${squash(c.title)}`)) problems.push(`${page}: ${c.id} row starts "${head.slice(0, 80)}", expected "${id} ${c.title}"`);
    c.rules.forEach((m, j) => {
      const row = rows[j];
      if (!row) return;
      const rule = data.rules.find((r) => r.id === m.id);
      if (!rule) {
        problems.push(`${page}: ${c.id} lists ${m.id}, which has no rule page`);
        return;
      }
      const cells = textOf(row[2] ?? '');
      if (row[1] !== m.id || !row[2]?.includes(`<a class="mono" href="/rules/${m.id}/">${m.id}</a>`)) problems.push(`${page}: ${c.id} row ${j + 1} does not link ${m.id}`);
      if (!cells.includes(`${m.id} (${platformsPhrase(rule, data.vendors, 'shortName')})`) || !cells.endsWith(squash(m.note))) {
        problems.push(`${page}: ${c.id} row ${j + 1} is "${cells}"`);
      }
    });
  });
  if (!new RegExp(`<th scope="col">${frameworkColumn(f)}</th>`).test(byReq)) problems.push(`${page}: first column is not "${frameworkColumn(f)}"`);

  // CIS: an H3 per benchmark with its name and version, then the listings it was checked against.
  if (f.benchmarks !== undefined) {
    const h3s = [...byReq.matchAll(/<h3 id="([^"]+)">([\s\S]*?)<\/h3>/g)];
    const wantH3 = groups.map((g) => `${g.benchmark?.id ?? '?'}: ${g.benchmark?.name ?? '?'} ${g.benchmark?.version ?? '?'}`);
    const gotH3 = h3s.map((m) => `${m[1] ?? ''}: ${textOf(m[2] ?? '')}`);
    if (JSON.stringify(gotH3) !== JSON.stringify(wantH3)) problems.push(`${page}: benchmark headings ${JSON.stringify(gotH3)}, expected ${JSON.stringify(wantH3)}`);
    groups.forEach((g, i) => {
      const start = h3s[i]?.index ?? -1;
      const end = h3s[i + 1]?.index ?? byReq.length;
      if (start >= 0) checkedIn(byReq.slice(start, end), g.controls, `benchmark ${g.benchmark?.id ?? '?'}`);
    });
  }
  return problems;
}

function indexProblems(html: string, published: SiteFramework[], data: SiteData): string[] {
  const page = '/frameworks/';
  const problems = pageProblems(page, html, FRAMEWORKS_INDEX_TITLE, FRAMEWORKS_INDEX_DESCRIPTION, 'Frameworks', frameworksDisclaimer(published), 1);
  const main = mainOf(html);
  const items = [...main.matchAll(/<li><a href="\/frameworks\/([^/"]+)\/">([\s\S]*?)<\/a>([\s\S]*?)<\/li>/g)];
  const got = items.map((m) => `${m[1] ?? ''} | ${textOf(m[2] ?? '')} | ${textOf(m[3] ?? '')}`);
  const want = published.map((f) => `${f.slug} | ${frameworkLabel(f)} | : ${frameworkSummary(f, data.vendors)}`);
  if (JSON.stringify(got) !== JSON.stringify(want)) problems.push(`${page}: entries ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
  return problems;
}

/**
 * Every problem with the framework pages of the build in `dist`, for the site
 * data `data` it read; [] when there is none. `repo` dates the sitemap entries.
 */
export function frameworkPagesProblems(dist: string, data: SiteData, repo: string): string[] {
  const problems: string[] = [];
  const published = data.frameworks.filter((f) => f.published);
  for (const f of published) if (f.ruleCount < 5) problems.push(`${f.slug}: published with ${f.ruleCount} rules`);

  const index = join(dist, 'frameworks', 'index.html');
  if (published.length === 0) {
    if (existsSync(join(dist, 'frameworks'))) problems.push('/frameworks/ exists with no published framework');
  } else if (!existsSync(index)) {
    problems.push('/frameworks/: no page');
  } else {
    problems.push(...indexProblems(readFileSync(index, 'utf8'), published, data));
  }
  for (const f of data.frameworks) {
    const file = join(dist, 'frameworks', f.slug, 'index.html');
    if (!f.published) {
      if (existsSync(file)) problems.push(`/frameworks/${f.slug}/: built, but not published`);
      continue;
    }
    if (!existsSync(file)) {
      problems.push(`/frameworks/${f.slug}/: no page`);
      continue;
    }
    problems.push(...frameworkPageProblems(readFileSync(file, 'utf8'), f, data));
  }

  // The footer's Tool column links /frameworks/ exactly when a framework is published.
  for (const file of ['index.html', '404.html', join('rules', data.rules[0]?.id ?? '', 'index.html')]) {
    const foot = /<footer class="site-foot">([\s\S]*?)<\/footer>/.exec(readFileSync(join(dist, file), 'utf8'))?.[1] ?? '';
    const tool = /<h2>Tool<\/h2>([\s\S]*?)<\/ul>/.exec(foot)?.[1] ?? '';
    const linked = tool.includes('<a href="/frameworks/">Frameworks</a>');
    if (linked !== published.length > 0) problems.push(`${file}: footer ${linked ? 'links' : 'does not link'} /frameworks/ with ${published.length} published`);
    if ((foot.match(/\/frameworks\//g) ?? []).length !== (linked ? 1 : 0)) problems.push(`${file}: footer links /frameworks/ outside the Tool column`);
  }

  // The sitemap lists the index and each published page, dated by the mapping files (preflight C11, D5).
  const entries = sitemapEntries(dist).filter((e) => e.loc.startsWith(`${ORIGIN}/frameworks/`));
  const dates = new Map(published.map((f) => [`${ORIGIN}/frameworks/${f.slug}/`, frameworkLastmod(repo, f.slug, data.build.releaseDate)]));
  if (published.length > 0) dates.set(`${ORIGIN}/frameworks/`, [...dates.values()].sort().reverse()[0] ?? data.build.releaseDate);
  const got = entries.map((e) => `${e.loc} ${e.lastmod?.slice(0, 10) ?? '-'}`).sort();
  const want = [...dates].map(([loc, date]) => `${loc} ${date}`).sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) problems.push(`sitemap: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
  return problems;
}
