// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { ABOUT_PLACEHOLDER } from './src/lib/flags.mjs';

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
      filter: (page) => {
        const path = new URL(page).pathname;
        if (/\/404\/?$/.test(path)) return false;
        // A noindex page does not belong in the sitemap.
        return !(ABOUT_PLACEHOLDER && path === '/about/');
      },
    }),
  ],
});
