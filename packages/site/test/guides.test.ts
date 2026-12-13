import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { getSiteData } from '../src/lib/data';
import { fileCommitDate } from '../src/lib/page-dates.mjs';
import { repoPath, repoRoot } from '../src/lib/repo';
import { ORIGIN, sitemapEntries } from './dist-checks';

const dist = repoPath('packages/site/dist');
const source = repoPath('packages/docs/content/guides');
const slugs = Object.keys(JSON.parse(readFileSync(join(source, '_meta.json'), 'utf8')) as Record<string, string>);
const page = (path: string) => readFileSync(join(dist, path, 'index.html'), 'utf8');
const data = getSiteData();

test('the guide index, quickstart and both migrated guides are indexable and in the sitemap', () => {
  expect(slugs.sort()).toEqual(['automating-network-compliance', 'cisco-ios-hardening-checklist']);
  const guideUrls = ['/guides/', '/guides/first-config-check/', ...slugs.map((slug) => '/guides/' + slug + '/')].map((path) => ORIGIN + path);
  expect(sitemapEntries(dist).map((entry) => entry.loc).filter((loc) => loc.startsWith(ORIGIN + '/guides/')).sort())
    .toEqual(guideUrls.sort());
  expect(page('/')).toContain('href="/guides/"');
  const quickstart = '/guides/first-config-check/';
  for (const path of ['/', '/play/', '/guides/']) {
    expect(page(path)).toContain('href="' + quickstart + '"');
  }
  expect(page(quickstart)).toContain('href="/rules/NET-MGMT-001/"');
  expect(page('/guides/')).not.toContain('content="noindex, follow"');
  for (const slug of slugs) {
    const path = '/guides/' + slug + '/';
    expect(page('/guides/')).toContain('href="' + path + '"');
    const html = page(path);
    expect(html).not.toContain('content="noindex, follow"');
    expect(html).toContain('rel="canonical" href="' + ORIGIN + path + '"');
    const modified = fileCommitDate(repoRoot(), 'packages/site/src/pages' + path + 'index.astro') ?? data.build.releaseDate;
    expect(html).toContain('datetime="' + modified + '"');
    const json = [...html.matchAll(/<script type="application\/ld\+json">([^<]+)<\/script>/g)].map((m) => JSON.parse(m[1] ?? '') as Record<string, unknown>);
    expect(json).toContainEqual(expect.objectContaining({ '@type': 'BreadcrumbList' }));
    expect(json).toContainEqual(expect.objectContaining({ '@type': 'TechArticle', url: ORIGIN + path, dateModified: modified, headline: html.match(/<h1>([^<]+)<\/h1>/)?.[1] }));
    const mdx = readFileSync(join(source, slug + '.mdx'), 'utf8');
    // Nextra also generated heading IDs for the installation tabs.
    for (const [, items] of mdx.matchAll(/<Tabs items=\{\[([^\]]+)\]\}/g)) {
      for (const [, tab] of (items ?? '').matchAll(/'([^']+)'/g)) {
        expect({ slug, tab, count: html.split('id="' + tab + '"').length - 1 }).toMatchObject({ count: 1 });
      }
    }
    for (const [, heading] of mdx.matchAll(/^#{2,3} (.+)$/gm)) {
      const id = heading?.toLowerCase().replace(/[^a-z0-9 -]/g, '').replaceAll(' ', '-');
      expect({ slug, id, present: html.includes('id="' + id + '"') }).toMatchObject({ present: true });
    }
    expect(html).toContain('href="/topics/');
    expect(html).toContain('href="/ci/');
  }
});

test('Cisco recommendations have real rule examples or an explicit manual review marker', () => {
  const path = '/guides/cisco-ios-hardening-checklist/';
  const html = page(path);
  expect(page('/vendors/cisco-ios/')).toContain('href="' + path + '"');
  expect(page('/topics/telnet/')).toContain('href="' + path + '"');
  const items = [...html.matchAll(/<section class="recommendation">([\s\S]*?)<\/section>/g)];
  expect(items.length).toBeGreaterThanOrEqual(20);
  expect(html).toContain('Not checked by SentriFlow');
  for (const [, item = ''] of items) {
    const id = item.match(/href="\/rules\/([^/]+)\/"/)?.[1];
    expect(item).toContain('<figure class="file">');
    if (!id) {
      expect(item).toContain('Not checked by SentriFlow');
      continue;
    }
    expect(item).toContain('Checked by');
    const example = data.rules.find((rule) => rule.id === id)?.examples;
    expect(example?.vendor).toBe('cisco-ios');
    const panel = item.match(/<pre[^>]*>([\s\S]*?)<\/pre>/)?.[1] ?? '';
    for (const line of example?.pass.text.trimEnd().split(/\r?\n/) ?? []) expect(panel).toContain(line);
  }
});
