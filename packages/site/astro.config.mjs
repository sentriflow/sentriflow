// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { readFileSync } from 'node:fs';
import { ABOUT_PLACEHOLDER } from './src/lib/flags.mjs';

// Rule pages that are not indexable (§10.1 indexing rule), and the pages of
// removed rules, are noindex and stay out of the sitemap. The build script writes the data file before Astro runs.
/** @type {{ build: { releaseDate: string }; rules: Array<{ id: string; indexable: boolean }>; removed: Array<{ id: string }> }} */
const siteData = JSON.parse(readFileSync(new URL('./src/data/site-data.json', import.meta.url), 'utf8'));
const noindexRules = new Set([
  ...siteData.rules.filter((r) => !r.indexable).map((r) => `/rules/${r.id}/`),
  // Removed rules keep a notice page, also noindex.
  ...siteData.removed.map((r) => `/rules/${r.id}/`),
]);

// Ruling C5: pages built from the data (catalogue, rules, vendors) change when a
// release does, so their lastmod is the release date. Static pages keep none
// until they get their git last-commit date.
const releaseDate = new Date(`${siteData.build.releaseDate}T00:00:00Z`);
/** @param {string} path */
const dataDriven = (path) => path.startsWith('/rules/') || path.startsWith('/vendors/');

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
      serialize: (item) => (dataDriven(new URL(item.url).pathname) ? { ...item, lastmod: releaseDate.toISOString() } : item),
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
