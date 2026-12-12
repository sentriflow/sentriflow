// The reviewed framework list, shared by the website (packages/site/src/lib/flags.mjs
// re-exports it), the site data script (scripts/site-data) and the VS Code
// extension build (packages/vscode/scripts/framework-data.ts). Plain .mjs with no
// imports, because Node (the Astro config), Bun and TypeScript all load it.

/**
 * The framework slugs whose mappings passed the independent review (decisions
 * 0022 §3 and 0025): samples from NIST CSF 2.0, PCI DSS v4.0.1 and CIS
 * Benchmarks. A slug is added here only after that review has passed and its
 * verdict is recorded. A framework is published only when it is
 * listed here, FRAMEWORKS_PUBLISHED (packages/site/src/lib/flags.mjs) is on and
 * it has at least five related rules (scripts/site-data/framework-data.ts), and
 * the site data script and the extension build fail when content/frameworks/
 * holds a file whose slug is not listed (scripts/site-data/frameworks.ts,
 * `loadFrameworks`).
 * @type {readonly string[]}
 */
export const REVIEWED_FRAMEWORKS = ['nist-csf', 'pci-dss', 'cis'];
