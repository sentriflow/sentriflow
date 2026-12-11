/**
 * The text on each page's share image (site design 6.5), one card per page.
 * Pure data: the renderer is in og.ts, so the layout can ask for a page's card
 * (for the alt text) without loading the image libraries.
 *
 * A card is keyed by its slug, which is also the image's file name:
 * `/` is "index", `/rules/CISCO-SEC-001/` is "rules/CISCO-SEC-001".
 */
import { guides } from './guides';
import { publishedTopics } from './topics';
import { getSiteData } from './data';
import { FRAMEWORKS_INDEX_TITLE, frameworkHeading, platformsPhrase, prereleaseHeading, ruleHeading, tierWord } from './text';

/** The address printed on every card (site design 6.5). */
export const CARD_DOMAIN = 'sentriflow.com.au';

export interface Card {
  eyebrow: string;
  title: string;
  footer?: string;
}

/** Hand-written pages. Their titles match the page's own title, without the site suffix. */
const STATIC: Record<string, Card> = {
  index: { eyebrow: 'Open source', title: 'A linter for network device configs.' },
  play: { eyebrow: 'Playground', title: 'Check a network config in your browser' },
  guides: { eyebrow: 'Guides', title: 'Network hardening guides' },
  topics: { eyebrow: 'Topics', title: 'Network configuration topics' },
  compare: { eyebrow: 'Tools', title: 'Where SentriFlow fits next to Batfish, Nipper and others' },
  corpus: { eyebrow: 'Corpus', title: 'What the rules found in public configs' },
  ci: { eyebrow: 'CI', title: 'Lint network configs in CI: GitHub Actions, GitLab, pre-commit' },
  changelog: { eyebrow: 'Releases', title: 'Changelog' },
  about: { eyebrow: 'About', title: 'About SentriFlow' },
  community: { eyebrow: 'Community', title: 'Get help, report a false positive, contribute' },
  'community/share-config': { eyebrow: 'Community', title: 'Share a config: test data for the parser and rules' },
  privacy: { eyebrow: 'Privacy', title: 'No cookies, no accounts, no tracking' },
  legal: { eyebrow: 'Legal', title: 'Licence, warranty and trademarks' },
  '404': { eyebrow: '404', title: 'Page not found' },
};

/** Slug of a page path: "/" is "index", "/rules/X/" is "rules/X", the 404 page is "404". */
export function ogSlug(path: string | undefined): string {
  if (path === undefined) return '404';
  const slug = path.replace(/^\/+|\/+$/g, '');
  return slug === '' ? 'index' : slug;
}

/** Absolute path of the page's image on the site, e.g. "/og/rules/CISCO-SEC-001.png". */
export function ogPath(path: string | undefined): string {
  return `/og/${ogSlug(path)}.png`;
}

/** Every card of the site, by slug. Built from the site data file and the static table. */
export function allCards(): Map<string, Card> {
  const data = getSiteData();
  const cards = new Map<string, Card>();
  for (const guide of Object.values(guides)) cards.set(ogSlug(guide.path), { eyebrow: 'Guides', title: guide.title });
  for (const [slug, card] of Object.entries(STATIC)) cards.set(slug, card);

  for (const topic of publishedTopics(data.rules)) {
    cards.set(`topics/${topic.slug}`, { eyebrow: 'Topics', title: topic.title });
  }
  const tier1 = data.vendors.filter((v) => v.tier === 'tier1').length;
  cards.set('rules', {
    eyebrow: 'Rules',
    title: 'All rules',
    footer: `${data.rules.length} rules · ${data.vendors.length} platforms`,
  });
  cards.set('vendors', {
    eyebrow: 'Platforms',
    title: `Supported platforms: ${tier1} Tier 1, ${data.vendors.length - tier1} Experimental`,
  });
  for (const rule of data.rules) {
    const platforms = platformsPhrase(rule, data.vendors, 'name').replace(/^all platforms$/, 'All platforms');
    cards.set(`rules/${rule.id}`, { eyebrow: rule.id, title: ruleHeading(rule), footer: `${rule.level} · ${platforms}` });
  }
  for (const removed of data.removed) {
    const where = removed.vendor === 'common' ? 'All platforms' : (data.vendors.find((v) => v.id === removed.vendor)?.name ?? removed.vendor);
    cards.set(`rules/${removed.id}`, { eyebrow: `${removed.id} (removed)`, title: removed.title, footer: `removed · ${where}` });
  }
  for (const pre of data.prerelease) {
    cards.set(`rules/${pre.id}`, { eyebrow: `${pre.id} (prerelease)`, title: prereleaseHeading(pre), footer: `prerelease · ${pre.prerelease}` });
  }
  for (const vendor of data.vendors) {
    cards.set(`vendors/${vendor.id}`, { eyebrow: 'Platform', title: vendor.name, footer: `${tierWord(vendor)} · ${vendor.ruleCount} rules` });
  }
  // Framework pages exist only for published frameworks (0022 §5); no counts on their cards.
  const frameworks = data.frameworks.filter((f) => f.published);
  if (frameworks.length > 0) cards.set('frameworks', { eyebrow: 'Frameworks', title: FRAMEWORKS_INDEX_TITLE });
  for (const f of frameworks) cards.set(`frameworks/${f.slug}`, { eyebrow: 'Framework', title: frameworkHeading(f) });
  return cards;
}

/** The card of a page path; throws when the page has none (the layout would name a missing image). */
export function cardFor(path: string | undefined): Card {
  const slug = ogSlug(path);
  const card = allCards().get(slug);
  if (!card) throw new Error(`No share-image card for ${path ?? '(404 page)'} (slug "${slug}"): add it to og-cards.ts`);
  return card;
}

/** What the image says, as one string: the alt text of og:image. */
export function cardText(card: Card): string {
  return [card.eyebrow, card.title, card.footer, CARD_DOMAIN]
    .filter((part): part is string => part !== undefined && part !== '')
    .map((part) => part.replace(/\.+$/, ''))
    .join('. ');
}
