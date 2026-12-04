// Build flags shared by astro.config.mjs (sitemap) and the pages.

/**
 * True while the About page still shows the owner-text placeholders. While it
 * is on, /about/ is served with noindex and left out of the sitemap. Set it to
 * false in the same change that adds the owner's text.
 * @type {boolean}
 */
export const ABOUT_PLACEHOLDER = false;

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
 * page is published (plan 1b Task 8, step 6). Turned on with extension 0.6.0
 * (0.6.1 is also published). Off, the home page's VS Code card would keep the
 * plain sentence and claim 2 would not say the extension links to the rule
 * pages.
 * @type {boolean}
 */
export const VSCODE_RULE_LINKS = true;

/**
 * True once a release carries the config sanitiser and the share-config
 * intake is turned on (the owner flips it, with the other steps of
 * "Turning intake on" in docs/config-intake.md; tests/github/intake-hold.test.ts
 * keeps the flag, the place of the issue form and the links to it together).
 * It turns on every link to the issue form: the "Open the issue form" button
 * on /community/share-config/, the playground's "Contribute this config" link
 * and the sentence under it, and the community page's paragraph. Off,
 * `#play-data` holds an empty `shareConfigUrl`: the sanitise button, the
 * preview and the copy still work, but the site offers no way to contribute.
 * @type {boolean}
 */
export const SHARE_CONFIG = true;

/**
 * On: the independent review of a sample of the framework mappings is done
 * (decision 0022 §5, plan 1C Task 10) for the frameworks in REVIEWED_FRAMEWORKS.
 * Off, nothing about the mappings is shown. It is read when the site data is
 * written: a framework is published (site data `frameworks[].published`,
 * preflight A7) when this is on, it is in REVIEWED_FRAMEWORKS and it has at
 * least five related rules. Rule pages show the "Related
 * controls" of published frameworks only, linked to /frameworks/<slug>/.
 * SITE_FRAMEWORKS_PUBLISHED=1 or =0 overrides it for one build (preflight B12).
 * @type {boolean}
 */
export const FRAMEWORKS_PUBLISHED = envFlag('SITE_FRAMEWORKS_PUBLISHED', true);

/**
 * The framework slugs whose mappings passed the independent review (decisions
 * 0022 §3 and 0025): NIST CSF 2.0 on a sample, PCI DSS v4.0.1 on every pair. A
 * slug is added here only after that review has passed and its verdict is
 * recorded. A framework is published only when it is
 * listed here, FRAMEWORKS_PUBLISHED is on and it has at least five related rules
 * (scripts/site-data/framework-data.ts), and the site data script fails when
 * content/frameworks/ holds a file whose slug is not listed
 * (scripts/site-data/frameworks.ts, `loadFrameworks`).
 * @type {readonly string[]}
 */
export const REVIEWED_FRAMEWORKS = ['nist-csf', 'pci-dss'];

/**
 * `1` or `0` in the environment variable `name`, else `fallback`.
 * @param {string} name
 * @param {boolean} fallback
 * @returns {boolean}
 */
function envFlag(name, fallback) {
  const value = typeof process === 'undefined' ? undefined : process.env[name];
  return value === '1' ? true : value === '0' ? false : fallback;
}
