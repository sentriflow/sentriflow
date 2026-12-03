// Build flags shared by astro.config.mjs (sitemap) and the pages.

/**
 * True while the About page still shows the owner-text placeholders. While it
 * is on, /about/ is served with noindex and left out of the sitemap. Set it to
 * false in the same change that adds the owner's text.
 * @type {boolean}
 */
export const ABOUT_PLACEHOLDER = true;

/**
 * True once the playground (/play/) exists (plan 1B). Until then no page links
 * to it: "Open in the playground" is not rendered.
 * @type {boolean}
 */
export const PLAYGROUND = false;

/**
 * True once the vendor pages (/vendors/ and /vendors/<id>/) are built. Until
 * then rule pages name the platform without linking it (a page that does not
 * exist is not linked), in the breadcrumb and in the facts box.
 * @type {boolean}
 */
export const VENDOR_PAGES = false;
