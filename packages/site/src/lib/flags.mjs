// Build flags shared by astro.config.mjs (sitemap) and the pages.

/**
 * True while the About page still shows the owner-text placeholders. While it
 * is on, /about/ is served with noindex and left out of the sitemap. Set it to
 * false in the same change that adds the owner's text.
 * @type {boolean}
 */
export const ABOUT_PLACEHOLDER = true;
