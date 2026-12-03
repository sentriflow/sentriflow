/**
 * Checks the built site in dist/. Run `bun run build` first (CI does).
 *
 * The home-page demonstration is compared with the real CLI run on the same
 * fixture, so the page can never show findings the tool does not print.
 */
import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { ABOUT_PLACEHOLDER } from '../src/lib/flags.mjs';

const SITE = resolve(import.meta.dir, '..');
const DIST = join(SITE, 'dist');
const REPO = resolve(SITE, '..', '..');
const FIXTURE = join(REPO, 'tests', 'fixtures', 'site', 'edge-rtr-01.cfg');
const ORIGIN = 'https://www.sentriflow.com.au';

const PAGES = ['/', '/about/', '/privacy/', '/legal/', '/community/'];
/** Pages in the sitemap: About stays out while it is noindex (ABOUT_PLACEHOLDER). */
const INDEXED = PAGES.filter((p) => !(ABOUT_PLACEHOLDER && p === '/about/'));

// Fail fast, not with a pile of ENOENTs: these tests check the built site.
if (!existsSync(join(DIST, 'index.html'))) {
  throw new Error(`${DIST} is missing: run \`bun run build\` in packages/site first`);
}

function read(path: string): string {
  return readFileSync(join(DIST, path), 'utf8');
}

function pageFile(urlPath: string): string {
  return urlPath.endsWith('/') ? `${urlPath}index.html` : urlPath;
}

function htmlFiles(dir: string = DIST): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...htmlFiles(full));
    else if (name.endsWith('.html')) out.push(full);
  }
  return out;
}

function decode(text: string): string {
  return text
    .replace(/<[^>]+>/g, '')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

interface Triple {
  ruleId: string;
  level: string;
  line: number;
}

function key(t: Triple): string {
  return `${t.ruleId}|${t.level}|${t.line}`;
}

interface CliJsonResult {
  passed: boolean;
  ruleId: string;
  level: string;
  loc?: { startLine: number };
}

/** Runs the workspace CLI exactly as a user would, on the demo fixture. */
function runCli(format: 'json' | 'human'): { stdout: string; stderr: string } {
  // --no-config: a config file in a parent directory of a checkout is trusted
  // code that can change the rule set; the site build does not load one.
  const proc = Bun.spawnSync(
    [process.execPath, 'packages/cli/index.ts', '-f', format, '--no-config', FIXTURE],
    { cwd: REPO, env: { ...process.env, NO_COLOR: '1' } },
  );
  return { stdout: proc.stdout.toString(), stderr: proc.stderr.toString() };
}

describe('site source', () => {
  test('imports neither the engine nor its types (the site reads the data file only)', () => {
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else if (/\.(astro|ts|mjs|js|tsx)$/.test(name)) {
          if (/@sentriflow\/(core|rules-default)/.test(readFileSync(full, 'utf8'))) offenders.push(relative(SITE, full));
        }
      }
    };
    walk(join(SITE, 'src'));
    expect(offenders).toEqual([]);
  });
});

describe('home page', () => {
  test('canonical tag and a single h1 with the headline', () => {
    const html = read('index.html');
    expect(html).toContain(`<link rel="canonical" href="${ORIGIN}/">`);
    const h1s = html.match(/<h1[\s>][\s\S]*?<\/h1>/g) ?? [];
    expect(h1s.length).toBe(1);
    expect(decode(h1s[0] ?? '').trim()).toBe('A linter for network device configs.');
  });

  test('findings list equals the CLI -f json output for the fixture', () => {
    const { stdout } = runCli('json');
    const parsed = JSON.parse(stdout) as { results: CliJsonResult[] };
    const cli: Triple[] = parsed.results
      .filter((r) => !r.passed)
      .map((r) => ({ ruleId: r.ruleId, level: r.level, line: (r.loc?.startLine ?? -1) + 1 }));
    // The demonstration must show at least one error (site design 4.3, build rule).
    expect(cli.some((t) => t.level === 'error')).toBe(true);

    const html = read('index.html');
    const page: Triple[] = [];
    for (const m of html.matchAll(
      /<li class="f"[^>]*data-rule="([^"]+)" data-level="([^"]+)" data-line="(\d+)"/g,
    )) {
      const [, ruleId, level, line] = m;
      if (!ruleId || !level || !line) continue;
      page.push({ ruleId, level, line: Number(line) });
    }
    expect(page.map(key).sort()).toEqual(cli.map(key).sort());
  });

  test('every finding line is marked in the file panel with its worst severity', () => {
    const { stdout } = runCli('json');
    const parsed = JSON.parse(stdout) as { results: CliJsonResult[] };
    const rank: Record<string, number> = { info: 1, warning: 2, error: 3 };
    const worst = new Map<number, string>();
    for (const r of parsed.results) {
      if (r.passed || !r.loc) continue;
      const line = r.loc.startLine + 1;
      const prev = worst.get(line);
      if (!prev || (rank[r.level] ?? 0) > (rank[prev] ?? 0)) worst.set(line, r.level);
    }
    const cls: Record<string, string> = { error: 'e', warning: 'w', info: 'n' };
    const html = read('index.html');
    const marked = new Map<number, string>();
    for (const m of html.matchAll(/<span class="l( [ewn])?" id="L(\d+)"/g)) {
      const [, mark, line] = m;
      if (mark) marked.set(Number(line), mark.trim());
    }
    expect(marked).toEqual(new Map([...worst].map(([l, lv]) => [l, cls[lv] ?? '?'])));
  });

  test('the terminal block reproduces the CLI -f human output', () => {
    const { stdout, stderr } = runCli('human');
    const html = read('index.html');
    const block = html.match(/<pre[^>]*id="cli-output"[^>]*>([\s\S]*?)<\/pre>/);
    expect(block?.[1]).toBeDefined();
    const shown = decode(block?.[1] ?? '');
    // The page shortens the absolute file path to the file name; nothing else changes.
    const expected = `sentriflow -f human edge-rtr-01.cfg\n${stderr}${stdout.replace(FIXTURE, 'edge-rtr-01.cfg')}`;
    expect(shown.trimEnd()).toBe(expected.trimEnd());
  });
});

describe('other pages', () => {
  test.each(PAGES)('%s exists with an absolute trailing-slash canonical tag', (path) => {
    const html = read(pageFile(path));
    expect(html).toContain(`<link rel="canonical" href="${ORIGIN}${path}">`);
    expect((html.match(/<h1[\s>]/g) ?? []).length).toBe(1);
  });

  test('404.html exists and is noindex', () => {
    const html = read('404.html');
    expect(html).toContain('<meta name="robots" content="noindex, follow">');
  });

  test('sitemap lists the indexable pages (not 404, not About while it is a placeholder)', () => {
    const index = read('sitemap-index.xml');
    const locs: string[] = [];
    for (const m of index.matchAll(/<loc>([^<]+)<\/loc>/g)) {
      const url = m[1] ?? '';
      expect(url.startsWith(`${ORIGIN}/`)).toBe(true);
      const sub = read(url.slice(ORIGIN.length));
      for (const n of sub.matchAll(/<loc>([^<]+)<\/loc>/g)) locs.push(n[1] ?? '');
    }
    expect(locs.sort()).toEqual(INDEXED.map((p) => `${ORIGIN}${p}`).sort());
    if (ABOUT_PLACEHOLDER) expect(locs.length).toBe(4);
  });

  test('About is noindex exactly while it shows the placeholder', () => {
    const html = read('about/index.html');
    const noindex = html.includes('<meta name="robots" content="noindex">');
    const placeholder = decode(html).includes('to be supplied');
    expect({ noindex, placeholder }).toEqual({ noindex: ABOUT_PLACEHOLDER, placeholder: ABOUT_PLACEHOLDER });
  });

  test('About does not mention the former hosted service', () => {
    const text = decode(read('about/index.html')).toLowerCase();
    for (const word of ['hosted', 'saas', 'licensing service', 'subscription']) {
      expect(text).not.toContain(word);
    }
  });
});

describe('Cloudflare Pages files', () => {
  test('_redirects has the exact short and legacy redirects', () => {
    const lines = read('_redirects').split(/\r?\n/).map((l) => l.trim());
    for (const want of [
      '/about /about/ 301',
      '/contact /community/ 301',
      '/privacy /privacy/ 301',
      '/terms /legal/ 301',
      '/cookies /privacy/ 301',
      '/portal/signup / 301',
      '/discord https://github.com/sentriflow/sentriflow/discussions 302',
      '/github https://github.com/sentriflow/sentriflow 302',
      '/vscode https://marketplace.visualstudio.com/items?itemName=sentriflow.sentriflow-vscode 302',
      '/rules https://docs.sentriflow.com.au/rules/ 302',
      '/rules/* https://docs.sentriflow.com.au/rules/ 302',
    ]) {
      expect(lines).toContain(want);
    }
    // /rules (no slash) must come first, so it is not left to the splat.
    expect(lines.indexOf('/rules https://docs.sentriflow.com.au/rules/ 302')).toBeLessThan(
      lines.indexOf('/rules/* https://docs.sentriflow.com.au/rules/ 302'),
    );
  });

  test('_headers sets the security headers', () => {
    const headers = read('_headers');
    expect(headers).toMatch(/^\s*Strict-Transport-Security: max-age=\d+/m);
    expect(headers).toMatch(/^\s*X-Content-Type-Options: nosniff$/m);
    expect(headers).toMatch(/^\s*Referrer-Policy: strict-origin-when-cross-origin$/m);
    const csp = headers.match(/^\s*Content-Security-Policy: (.+)$/m)?.[1] ?? '';
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
  });

  test('robots.txt points at the sitemap and security.txt is valid', () => {
    expect(read('robots.txt')).toContain(`Sitemap: ${ORIGIN}/sitemap-index.xml`);
    const sec = read('.well-known/security.txt');
    expect(sec).toMatch(/^Contact: https:\/\/github\.com\/sentriflow\/sentriflow\/security\/advisories\/new$/m);
    // Fails by design once Expires has passed: renew it in
    // public/.well-known/security.txt before 2027-12-01.
    const expires = sec.match(/^Expires: (.+)$/m)?.[1];
    expect(expires).toBeDefined();
    expect(Date.parse(expires ?? '')).toBeGreaterThan(Date.now());
  });
});

describe('every page', () => {
  const files = () => htmlFiles();

  test('has no banned words (pricing, accounts, compliance claims) and no dollar sign', () => {
    for (const file of files()) {
      const html = readFileSync(file, 'utf8');
      for (const banned of [/\bprice\b/i, /\$/, /\bSign In\b/i, /\bsubscription\b/i, /\bcompliant\b/i]) {
        expect({ file: relative(DIST, file), hit: banned.test(html) }).toEqual({
          file: relative(DIST, file),
          hit: false,
        });
      }
    }
  });

  test('ships no HTML comments (source notes stay in the source)', () => {
    for (const file of files()) {
      const name = relative(DIST, file);
      expect({ name, comment: readFileSync(file, 'utf8').includes('<!--') }).toEqual({ name, comment: false });
    }
  });

  test('loads the copy script at most once per page', () => {
    for (const file of files()) {
      const name = relative(DIST, file);
      const n = (readFileSync(file, 'utf8').match(/<script\b[^>]*\ssrc="\/copy\.js"/g) ?? []).length;
      expect({ name, ok: n <= 1 }).toEqual({ name, ok: true });
    }
  });

  test('has no inline script or style, so the CSP holds', () => {
    for (const file of files()) {
      const html = readFileSync(file, 'utf8');
      const name = relative(DIST, file);
      expect({ name, inlineStyle: /<style[\s>]|\sstyle="/.test(html) }).toEqual({ name, inlineStyle: false });
      for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
        // Structured data is not executed, so the CSP does not apply to it.
        if (/\stype="application\/ld\+json"/.test(m[1] ?? '')) continue;
        expect({ name, src: /\ssrc="\/[^"]+\.js"/.test(m[1] ?? ''), body: (m[2] ?? '').trim() }).toEqual({
          name,
          src: true,
          body: '',
        });
      }
    }
  });

  test('client JavaScript stays within the 1 KB copy-button budget', () => {
    const scripts = new Set<string>();
    for (const file of files()) {
      for (const m of readFileSync(file, 'utf8').matchAll(/<script\b[^>]*\ssrc="([^"]+)"/g)) {
        if (m[1]) scripts.add(m[1]);
      }
    }
    expect([...scripts]).toEqual(['/copy.js']);
    expect(statSync(join(DIST, 'copy.js')).size).toBeLessThanOrEqual(1024);
  });

  test('every internal link resolves to a built file, an anchor, or a redirect', () => {
    const redirects = read('_redirects')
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
    for (const file of files()) {
      const html = readFileSync(file, 'utf8');
      for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
        const raw = m[1] ?? '';
        if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) continue; // external, mailto
        const [pathPart = '', hash] = raw.split('#');
        let target = file;
        if (pathPart) {
          if (!pathPart.startsWith('/')) {
            broken.push(`${relative(DIST, file)}: relative link ${raw}`);
            continue;
          }
          const path = pathPart.split('?')[0] ?? '';
          const isRedirect = redirects.some((src) =>
            src.endsWith('*') ? path.startsWith(src.slice(0, -1)) : path === src,
          );
          if (isRedirect && !hash) continue;
          target = join(DIST, ...pageFile(path).split('/'));
          if (!target.startsWith(DIST + sep) || !existsSync(target)) {
            broken.push(`${relative(DIST, file)}: ${raw}`);
            continue;
          }
        }
        if (hash && target.endsWith('.html') && !idsOf(target).has(hash)) {
          broken.push(`${relative(DIST, file)}: missing anchor ${raw}`);
        }
      }
    }
    expect(broken).toEqual([]);
  });
});
