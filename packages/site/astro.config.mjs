// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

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
  integrations: [sitemap({ filter: (page) => !/\/404\/?$/.test(new URL(page).pathname) })],
});
