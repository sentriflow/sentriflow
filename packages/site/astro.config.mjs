// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ABOUT_PLACEHOLDER } from './src/lib/flags.mjs';

// Rule pages that are not indexable (§10.1 indexing rule), and the pages of
// removed rules, are noindex and stay out of the sitemap. The build script writes the data file before Astro runs.
/** @type {{ build: { releaseDate: string }; rules: Array<{ id: string; indexable: boolean; lastModified: string }>; removed: Array<{ id: string }> }} */
const siteData = JSON.parse(readFileSync(new URL('./src/data/site-data.json', import.meta.url), 'utf8'));
const noindexRules = new Set([
  ...siteData.rules.filter((r) => !r.indexable).map((r) => `/rules/${r.id}/`),
  // Removed rules keep a notice page, also noindex.
  ...siteData.removed.map((r) => `/rules/${r.id}/`),
]);

// Ruling C5, sitemap lastmod. Rule pages carry rule.lastModified (the git date of
// the content file, or the release date). The vendor pages, the vendors index and
// the catalogue change with a release, so they carry the release date. Static
// pages carry the git last-commit date of their source file.
const releaseDate = siteData.build.releaseDate;
const ruleDates = new Map(siteData.rules.map((r) => [`/rules/${r.id}/`, r.lastModified]));
/** @param {string} date */
const iso = (date) => new Date(`${date.slice(0, 10)}T00:00:00Z`).toISOString();

const STATIC_PAGES = /** @type {Record<string, string>} */ ({
  '/': 'index.astro',
  '/about/': 'about/index.astro',
  '/community/': 'community/index.astro',
  '/privacy/': 'privacy/index.astro',
  '/legal/': 'legal/index.astro',
});
/** One `git log` pass over the pages folder: newest commit date per source file. Empty when git is unavailable. */
function pageCommitDates() {
  /** @type {Map<string, string>} */
  const dates = new Map();
  try {
    const root = fileURLToPath(new URL('./', import.meta.url));
    const out = execFileSync('git', ['log', '--format=@%cs', '--name-only', '--', 'src/pages'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    let date = '';
    for (const line of out.split(/\r?\n/)) {
      if (line.startsWith('@')) date = line.slice(1);
      else if (line.trim() && date) {
        const file = line.trim().replace(/^packages\/site\/src\/pages\//, '').replace(/^src\/pages\//, '');
        if (!dates.has(file)) dates.set(file, date);
      }
    }
  } catch {
    // No git (an exported tarball): static pages fall back to the release date.
  }
  return dates;
}
const commitDates = pageCommitDates();
/** @param {string} path */
const lastmodOf = (path) => {
  const rule = ruleDates.get(path);
  if (rule) return iso(rule);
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
        if (noindexRules.has(path)) return false;
        return !(ABOUT_PLACEHOLDER && path === '/about/');
      },
    }),
  ],
});
