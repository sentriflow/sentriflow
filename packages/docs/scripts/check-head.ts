#!/usr/bin/env bun
/**
 * Post-build check of the static export (out/): every page declares a
 * canonical URL and social tags of its own.
 *
 * - An indexable page's canonical is its own absolute URL on the docs origin,
 *   in the deployed trailing-slash form; a noindex page may point elsewhere.
 * - og:url equals the canonical.
 * - og:title and twitter:title are the page's own title, with the site name
 *   as a suffix; og:description and twitter:description equal the meta description.
 * - No two indexable pages share an og:title or an og:description.
 * - Each of these tags appears exactly once, and none keeps a site-wide
 *   default ("SentriFlow Documentation", "A network configuration linter", ...).
 * - The home page and two articles must be among the pages checked.
 *
 * Usage (after `NODE_ENV=production bun run build`):
 *   bun run scripts/check-head.ts [outDir]
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';

const ORIGIN = 'https://docs.sentriflow.com.au';
const SUFFIX = ' – SentriFlow Docs';
const OUT = process.argv[2] ?? join(dirname(import.meta.path), '..', 'out');
const REQUIRED = ['/', '/guides/cisco-ios-hardening-checklist/', '/guides/fleet-policy/', '/getting-started/installation/'];
/** Tags a page must have exactly once. */
const ONCE = ['title', 'description', 'canonical', 'og:title', 'og:description', 'og:url', 'twitter:title', 'twitter:description'];
/** Site-wide values a page must not show as its own: the old shared share tags and the layout's defaults. */
const DEFAULTS = new Set([
  'SentriFlow Documentation',
  'A network configuration linter',
  'SentriFlow Docs',
  'A network configuration linter. Check Cisco, Juniper, Aruba, and more against security best practices.',
]);

function pages(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name !== '_next' && name !== '404') found.push(...pages(full));
    } else if (name === 'index.html') {
      found.push(full);
    }
  }
  return found;
}

function decode(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return m?.[1] === undefined ? undefined : decode(m[1]);
}

interface Head {
  title?: string;
  description?: string;
  robots?: string;
  canonical?: string;
  meta: Map<string, string>;
  /** Every value of each tag, in order: "title", "canonical" and meta names or properties. */
  all: Map<string, string[]>;
}

function readHead(html: string): Head {
  const end = html.indexOf('</head>');
  const head = end < 0 ? html : html.slice(0, end);
  const all = new Map<string, string[]>();
  const add = (key: string, value: string): void => {
    all.set(key, [...(all.get(key) ?? []), value]);
  };
  for (const m of head.matchAll(/<title>([^<]*)<\/title>/g)) add('title', decode(m[1] ?? ''));
  for (const m of head.matchAll(/<(meta|link)\b[^>]*>/g)) {
    const tag = m[0];
    if (m[1] === 'link') {
      const href = attr(tag, 'href');
      if (attr(tag, 'rel') === 'canonical' && href !== undefined) add('canonical', href);
      continue;
    }
    const key = attr(tag, 'property') ?? attr(tag, 'name');
    const content = attr(tag, 'content');
    if (key !== undefined && content !== undefined) add(key, content);
  }
  const meta = new Map<string, string>();
  for (const [key, values] of all) if (values[0] !== undefined) meta.set(key, values[0]);
  const title = meta.get('title');
  const description = meta.get('description');
  const robots = meta.get('robots');
  const canonical = meta.get('canonical');
  return {
    ...(title !== undefined ? { title } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(robots !== undefined ? { robots } : {}),
    ...(canonical !== undefined ? { canonical } : {}),
    meta,
    all,
  };
}

if (!existsSync(OUT)) {
  console.error(`No build output at ${OUT}. Run "NODE_ENV=production bun run build" first.`);
  process.exit(1);
}

const errors: string[] = [];
const ogTitles = new Map<string, string>();
const ogDescriptions = new Map<string, string>();
const checked: string[] = [];

for (const file of pages(OUT).sort()) {
  const rel = relative(OUT, dirname(file)).split(sep).join('/');
  const path = rel === '' ? '/' : `/${rel}/`;
  const own = `${ORIGIN}${path}`;
  const head = readHead(readFileSync(file, 'utf8'));
  const noindex = /noindex/i.test(head.robots ?? '');
  const fail = (msg: string): void => {
    errors.push(`${path}: ${msg}`);
  };
  checked.push(path);

  for (const key of ONCE) {
    const n = head.all.get(key)?.length ?? 0;
    if (n > 1) fail(`${n} ${key} tags, expected exactly one`);
  }
  for (const [key, values] of head.all) {
    if (key === 'og:site_name') continue;
    for (const value of values) if (DEFAULTS.has(value)) fail(`${key} keeps the site-wide default "${value}"`);
  }

  const ogTitle = head.meta.get('og:title');
  const ogDescription = head.meta.get('og:description');
  const ogUrl = head.meta.get('og:url');

  if (!head.canonical) fail('no <link rel="canonical">');
  else if (!noindex && head.canonical !== own) fail(`canonical is ${head.canonical}, expected ${own}`);
  if (ogUrl !== head.canonical) fail(`og:url is ${ogUrl ?? '(none)'}, expected the canonical ${head.canonical ?? '(none)'}`);

  if (!head.title) fail('no <title>');
  if (!ogTitle) fail('no og:title');
  else {
    if (ogTitle !== head.title) fail(`og:title "${ogTitle}" differs from <title> "${head.title ?? ''}"`);
    if (!ogTitle.endsWith(SUFFIX) || ogTitle.length <= SUFFIX.length) fail(`og:title "${ogTitle}" is not "<page title>${SUFFIX}"`);
  }
  if (head.meta.get('twitter:title') !== ogTitle) fail('twitter:title differs from og:title');

  if (!head.description) fail('no meta description');
  if (!ogDescription) fail('no og:description');
  else if (ogDescription !== head.description) fail('og:description differs from the meta description');
  if (head.meta.get('twitter:description') !== ogDescription) fail('twitter:description differs from og:description');

  if (noindex) continue;
  for (const [value, seen] of [
    [ogTitle, ogTitles],
    [ogDescription, ogDescriptions],
  ] as const) {
    if (value === undefined) continue;
    const other = seen.get(value);
    if (other) fail(`shares "${value}" with ${other}`);
    else seen.set(value, path);
  }
}

for (const path of REQUIRED) {
  if (!checked.includes(path)) errors.push(`${path}: page not found in ${OUT}`);
}

if (errors.length > 0) {
  console.error(`Head check failed (${errors.length}):`);
  for (const e of errors) console.error(`  ${e}`);
  process.exit(1);
}
console.log(`Head check passed: ${checked.length} pages have a canonical URL and their own og and twitter tags.`);
