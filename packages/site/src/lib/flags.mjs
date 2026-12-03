// Build flags shared by astro.config.mjs (sitemap) and the pages.

/**
 * True while the About page still shows the owner-text placeholders. While it
 * is on, /about/ is served with noindex and left out of the sitemap. Set it to
 * false in the same change that adds the owner's text.
 * @type {boolean}
 */
export const ABOUT_PLACEHOLDER = true;

/**
 * True once the playground (/play/) exists (plan 1B Task 4). It turns on the
 * links to it: "Open in the playground" on rule pages that have an example
 * (ruling C5a) and "/play/?vendor=<id>" on vendor pages.
 * @type {boolean}
 */
export const PLAYGROUND = true;

/**
 * True once the vendor pages (/vendors/ and /vendors/<id>/) are built. Until
 * then rule pages name the platform without linking it (a page that does not
 * exist is not linked), in the breadcrumb and in the facts box.
 * @type {boolean}
 */
export const VENDOR_PAGES = true;

/**
 * True once the CI page (/ci/) exists (plan 1b Task 9). Off, the playground's
 * "Add it to CI" and the home page's "Set up CI" link to the docs CI guide.
 * @type {boolean}
 */
export const CI_PAGE = true;

/**
 * True once the Marketplace extension whose findings link each rule id to its
 * page is published (plan 1b Task 8, step 6: the owner flips it). Until then
 * the home page's VS Code card keeps the plain sentence and claim 2 does not
 * say the extension links to the rule pages.
 * @type {boolean}
 */
export const VSCODE_RULE_LINKS = false;

/**
 * True once a release carries the config sanitiser (gecko#60: the owner flips
 * it). It turns on the playground's "Contribute this config" link to the
 * share-config issue form and the sentence under it. Off, `#play-data` holds
 * an empty `shareConfigUrl`: the sanitise button, the preview and the copy
 * still work, but the panel offers no way to contribute.
 * @type {boolean}
 */
export const SHARE_CONFIG = false;
