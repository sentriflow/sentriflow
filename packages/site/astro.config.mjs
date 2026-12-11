// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ABOUT_PLACEHOLDER, SHARE_CONFIG } from './src/lib/flags.mjs';
import { fileCommitDate, pageCommitDates } from './src/lib/page-dates.mjs';

// Rule pages that are not indexable (§10.1 indexing rule), the pages of
// removed rules and the placeholders of prerelease-only ids are noindex and
// stay out of the sitemap. The build script writes the data file before Astro runs.
// SENTRIFLOW_SITE_DATA names another data file (src/lib/data.ts reads it too; test/prerelease-build.test.ts uses it).
/** @type {{ build: { releaseDate: string }; rules: Array<{ id: string; indexable: boolean; lastModified: string }>; removed: Array<{ id: string }>; prerelease: Array<{ id: string }>; frameworks: Array<{ slug: string; published: boolean }> }} */
const siteData = JSON.parse(readFileSync(process.env['SENTRIFLOW_SITE_DATA'] || new URL('./src/data/site-data.json', import.meta.url), 'utf8'));
const noindexRules = new Set([
  ...siteData.rules.filter((r) => !r.indexable).map((r) => `/rules/${r.id}/`),
  // Removed rules keep a notice page, also noindex.
  ...siteData.removed.map((r) => `/rules/${r.id}/`),
  // Ids only a prerelease has get a placeholder page, never indexed (spec Part B).
  ...siteData.prerelease.map((r) => `/rules/${r.id}/`),
]);

// Ruling C5, sitemap lastmod. Rule pages carry rule.lastModified (the later of the git date of
// the content file and the release date). The vendor pages, the vendors index and
// the catalogue change with a release, so they carry the release date. Static
// pages carry the git last-commit date of their source file (the release date in
// a shallow clone, where git would give the tip date for every file).
const releaseDate = siteData.build.releaseDate;
const ruleDates = new Map(siteData.rules.map((r) => [`/rules/${r.id}/`, r.lastModified]));
/** @param {string} date */
const iso = (date) => new Date(`${date.slice(0, 10)}T00:00:00Z`).toISOString();

const STATIC_PAGES = /** @type {Record<string, string>} */ ({
  '/': 'index.astro',
  '/play/': 'play/index.astro',
  '/compare/': 'compare/index.astro',
  '/corpus/': 'corpus/index.astro',
  '/ci/': 'ci/index.astro',
  '/about/': 'about/index.astro',
  '/community/': 'community/index.astro',
  '/community/share-config/': 'community/share-config/index.astro',
  '/privacy/': 'privacy/index.astro',
  '/legal/': 'legal/index.astro',
});
// Empty in a shallow clone or without git: static pages then carry the release date.
const commitDates = pageCommitDates(fileURLToPath(new URL('./', import.meta.url)));

// Framework pages (preflight D5) carry the git date of their mapping file, else the
// release date; the index the newest of them. Only published frameworks have pages.
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const frameworkDates = new Map(
  siteData.frameworks
    .filter((f) => f.published)
    .map((f) => [`/frameworks/${f.slug}/`, fileCommitDate(repoRoot, `packages/rules-default/content/frameworks/${f.slug}.yaml`) ?? releaseDate]),
);
if (frameworkDates.size > 0) frameworkDates.set('/frameworks/', [...frameworkDates.values()].sort().reverse()[0] ?? releaseDate);

/** @param {string} path */
const lastmodOf = (path) => {
  const dated = ruleDates.get(path) ?? frameworkDates.get(path);
  if (dated) return iso(dated);
  const source = STATIC_PAGES[path];
  return iso((source ? commitDates.get(source) : undefined) ?? releaseDate);
};

// www.sentriflow.com.au: static output for Cloudflare Pages.
export default defineConfig({
  site: 'https://www.sentriflow.com.au',
  trailingSlash: 'always',
  output: 'static',
  build: {
    format: 'directory',
    // One shared stylesheet, never inlined: the CSP allows style-src 'self' only.
    inlineStylesheets: 'never',
  },
  devToolbar: { enabled: false },
  integrations: [
    sitemap({
      serialize: (item) => ({ ...item, lastmod: lastmodOf(new URL(item.url).pathname) }),
      filter: (page) => {
        const path = new URL(page).pathname;
        if (/\/404\/?$/.test(path)) return false;
        // A noindex page does not belong in the sitemap.
        // Docs owns these routes until the guide redirects are verified.
        if (path.startsWith('/guides/')) return false;
        if (noindexRules.has(path)) return false;
        if (!SHARE_CONFIG && path === '/community/share-config/') return false;
        return !(ABOUT_PLACEHOLDER && path === '/about/');
      },
    }),
  ],
});
