/**
 * Checks of a built site that run on more than one build: the real dist/
 * (site.test.ts) and the fixture builds (frameworks-build.test.ts), so a page
 * that only a fixture renders gets the same link check.
 */
import { readChangelog } from '../src/lib/changelog';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

export const ORIGIN = 'https://www.sentriflow.com.au';

export function htmlFilesIn(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...htmlFilesIn(full));
    else if (name.endsWith('.html')) out.push(full);
  }
  return out;
}

/** The file a site path is served from: "/x/" is "/x/index.html". */
function pageFile(urlPath: string): string {
  return urlPath.endsWith('/') ? `${urlPath}index.html` : urlPath;
}

/**
 * Every internal link or source in `dist` that resolves to no built file, no
 * anchor on its target page and no redirect, as "<page>: <href>"; [] when all resolve.
 */
export function brokenLinks(dist: string): string[] {
  const redirects = readFileSync(join(dist, '_redirects'), 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/)[0] ?? '')
    .filter((src) => src.startsWith('/'));
  const ids = new Map<string, Set<string>>();
  const idsOf = (file: string): Set<string> => {
    let set = ids.get(file);
    if (!set) {
      set = new Set([...readFileSync(file, 'utf8').matchAll(/\sid="([^"]+)"/g)].map((m) => m[1] ?? ''));
      ids.set(file, set);
    }
    return set;
  };
  const broken: string[] = [];
  for (const file of htmlFilesIn(dist)) {
    const html = readFileSync(file, 'utf8');
    for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
      const raw = m[1] ?? '';
      if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) continue; // external, mailto
      const [pathPart = '', hash] = raw.split('#');
      let target = file;
      if (pathPart) {
        if (!pathPart.startsWith('/')) {
          broken.push(`${relative(dist, file)}: relative link ${raw}`);
          continue;
        }
        const path = pathPart.split('?')[0] ?? '';
        const isRedirect = redirects.some((src) => (src.endsWith('*') ? path.startsWith(src.slice(0, -1)) : path === src));
        if (isRedirect && !hash) continue;
        target = join(dist, ...pageFile(path).split('/'));
        if (!target.startsWith(dist + sep) || !existsSync(target)) {
          broken.push(`${relative(dist, file)}: ${raw}`);
          continue;
        }
      }
      if (hash && target.endsWith('.html') && !idsOf(target).has(hash)) {
        broken.push(`${relative(dist, file)}: missing anchor ${raw}`);
      }
    }
  }
  return broken;
}

export interface SitemapEntry {
  loc: string;
  lastmod: string | undefined;
}

/** Every <url> of the sitemaps the sitemap index of `dist` names. */
export function sitemapEntries(dist: string): SitemapEntry[] {
  const out: SitemapEntry[] = [];
  for (const m of readFileSync(join(dist, 'sitemap-index.xml'), 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)) {
    const sub = readFileSync(join(dist, (m[1] ?? '').slice(ORIGIN.length)), 'utf8');
    for (const u of sub.matchAll(/<url>([\s\S]*?)<\/url>/g)) {
      out.push({ loc: u[1]?.match(/<loc>([^<]+)<\/loc>/)?.[1] ?? '', lastmod: u[1]?.match(/<lastmod>([^<]+)<\/lastmod>/)?.[1] });
    }
  }
  return out;
}

/**
 * Words banned in site prose (ruling C6): prices, accounts, compliance claims,
 * CVSS and "<level> severity". Config text and engine output in <pre>/<code>
 * (`$9$` secrets, for example) are not prose, so they are left out.
 */
const SITE_BANNED: RegExp[] = [
  /\bprice\b/i,
  /[$€£]\s?\d[\d,]*(?:\.\d+)?(?![\w$])/, // a price; `$9$abc` (a Junos secret) is not one
  /\b\d+(?:\.\d+)?\s?(?:USD|AUD|EUR)\b/,
  /\bSign In\b/i,
  /\bsubscription\b/i,
  /\bcompliant\b/i,
  /\bcvss\b/i,
  /\b(?:critical|high|medium|low)[- ]severity\b/i,
];

/** Every page of `dist` whose prose uses a SITE_BANNED word, as "<page>: <word>: <text around it>". */
export function bannedWordHits(dist: string): string[] {
  const hits: string[] = [];
  for (const file of htmlFilesIn(dist)) {
    const prose = readFileSync(file, 'utf8')
      .replace(/<pre\b[\s\S]*?<\/pre>/g, ' ')
      .replace(/<code\b[\s\S]*?<\/code>/g, ' ');
    for (const word of SITE_BANNED) {
      const m = word.exec(prose);
      if (m) hits.push(`${relative(dist, file)}: ${String(word)}: ${prose.slice(Math.max(0, m.index - 60), m.index + 40).replace(/\s+/g, ' ')}`);
    }
  }
  return hits;
}

/** Only the exact archived release bodies may mention the UI in prose.
 * Check links and section IDs before removing any historical text. */
export function frameworkUiFiles(dist: string): string[] {
  const notes = readChangelog(false).filter((r) => r.html.includes('Related controls'));
  return htmlFilesIn(dist).filter((file) => {
    let html = readFileSync(file, 'utf8');
    if (html.includes('id="controls"') || /\bhref=["'](?:(?:https?:)?\/\/www\.sentriflow\.com\.au)?\/frameworks(?:[/?#'"])/i.test(html)) return true;
    if (file === join(dist, 'changelog', 'index.html')) {
      for (const release of notes) html = html.replace(release.html, '');
    }
    return html.includes('Related controls');
  });
}
