/**
 * Build-time framework data for the extension (build.mjs, `define`): the
 * framework mappings in packages/rules-default/content/frameworks/*.yaml, read
 * with the website's own loader and limited to the frameworks the website
 * publishes (decision 0022). A framework is bundled when FRAMEWORKS_PUBLISHED is
 * on, its slug is in REVIEWED_FRAMEWORKS and it has at least
 * FRAMEWORK_PAGE_MIN_RULES related rules: the site's rule. The files are read
 * whatever the flag: an unreviewed file fails the build as it fails the site
 * build, with FRAMEWORKS_PUBLISHED on or off, and CIS is refused outright.
 * Labels, the disclaimer and the PCI DSS title note come from the site's text
 * functions, so the wording has one source. Notes and check records stay on
 * the website.
 *
 * Not shipped: .vscodeignore drops scripts/**.
 */
import { RULE_DOCS_BASE } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { join } from 'node:path';
import { FRAMEWORK_PAGE_MIN_RULES } from '../../../scripts/site-data/framework-data';
import { loadFrameworks, type Framework } from '../../../scripts/site-data/frameworks';
import { REVIEWED_FRAMEWORKS } from '../../rules-default/src/reviewed-frameworks.mjs';
import { FRAMEWORKS_PUBLISHED } from '../../site/src/lib/flags.mjs';
import { frameworkDisclaimer, frameworkLabel, frameworkTitleNote } from '../../site/src/lib/text';
import type { BundledFramework } from '../src/frameworks/frameworkIndex';

export interface BundleOptions {
  /** The mapping files; by default packages/rules-default/content/frameworks. */
  dir?: string;
  /** The reviewed slugs; by default REVIEWED_FRAMEWORKS. */
  reviewed?: readonly string[];
  /** By default FRAMEWORKS_PUBLISHED. */
  published?: boolean;
}

const DEFAULT_DIR = join(import.meta.dir, '..', '..', 'rules-default', 'content', 'frameworks');

/** True for CIS: by slug, or by the benchmarks only a CIS file declares. */
const isCis = (fw: Framework): boolean => fw.slug === 'cis' || fw.benchmarks !== undefined;

function toBundled(fw: Framework): BundledFramework {
  const titleNote = frameworkTitleNote(fw);
  return {
    slug: fw.slug,
    label: frameworkLabel(fw),
    disclaimer: frameworkDisclaimer(fw),
    ...(titleNote === undefined ? {} : { titleNote }),
    pageUrl: new URL(`../frameworks/${fw.slug}/`, RULE_DOCS_BASE).href,
    controls: fw.controls.map((c) => ({ id: c.id, title: c.title, ruleIds: c.rules.map((m) => m.id) })),
  };
}

/**
 * The frameworks to bundle, in page order; none while `published` is off.
 * Throws FrameworkError for an unreviewed or invalid mapping file, and an
 * Error for CIS, with `published` on or off.
 */
export function bundledFrameworks(options: BundleOptions = {}): BundledFramework[] {
  const { dir = DEFAULT_DIR, reviewed = REVIEWED_FRAMEWORKS, published = FRAMEWORKS_PUBLISHED } = options;
  const frameworks = loadFrameworks(dir, new Set(allRules.map((r) => r.id)), undefined, reviewed);
  if (frameworks.some(isCis)) throw new Error('CIS mappings are never bundled in the extension');
  if (!published) return [];
  return frameworks
    .filter((fw) => new Set(fw.controls.flatMap((c) => c.rules.map((m) => m.id))).size >= FRAMEWORK_PAGE_MIN_RULES)
    .map(toBundled);
}

/** The esbuild `define` entry: the JSON of `bundledFrameworks(options)`. */
export function frameworkDefine(options?: BundleOptions): { __SENTRIFLOW_FRAMEWORKS__: string } {
  return { __SENTRIFLOW_FRAMEWORKS__: JSON.stringify(bundledFrameworks(options)) };
}
