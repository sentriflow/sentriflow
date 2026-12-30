/**
 * Checks the built site in dist/. Run `bun run build` first (CI does).
 *
 * The home-page demonstration is compared with the real CLI run on the same
 * fixture, so the page can never show findings the tool does not print.
 */
import { beforeAll, describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { ABOUT_PLACEHOLDER, CI_PAGE, FRAMEWORKS_PUBLISHED, PLAYGROUND, REVIEWED_FRAMEWORKS, SHARE_CONFIG, VENDOR_PAGES, VSCODE_RULE_LINKS } from '../src/lib/flags.mjs';
import { findingMessage } from '../src/lib/finding-message';
import { claim2, ruleLinksShipped, versionAtLeast } from '../src/lib/home';
import { readCiSnippet, readGithubLogSnippet, readSnippet, releasedCiVersion } from '../src/lib/snippets';
import { isShallowRepository } from '../src/lib/page-dates.mjs';
import { expectCoverageLinks } from './rule-coverage';
import { PRERELEASE_404, prereleaseProblems } from './prerelease-pages';
import { expectedH2s as expectedRuleH2s, relatedControlsProblems } from './related-controls';
import { bannedWordHits, brokenLinks, frameworkUiFiles, sitemapEntries, type SitemapEntry } from './dist-checks';
import { frameworkPagesProblems } from './framework-pages';
import { EXPERIMENTAL_MEANS, buildLabel, catalogueDescription, categorySlug, engineLabel, experimentalReason, renderMessage } from '../src/lib/text';
import { buildPlayground } from '../scripts/build-playground';
import { links as siteLinks } from '../src/lib/site';
import type { PlaygroundAssets, SiteData, SiteRule } from '../src/lib/types';

const SITE = resolve(import.meta.dir, '..');
const DIST = join(SITE, 'dist');
const REPO = resolve(SITE, '..', '..');
/** The engine the data file came from: the deploy job sets it to the release worktree (Task 15). */
const ENGINE_ROOT = resolve(process.env['SENTRIFLOW_ENGINE_ROOT'] || REPO);
const FIXTURE = join(REPO, 'tests', 'fixtures', 'site', 'edge-rtr-01.cfg');
const ORIGIN = 'https://www.sentriflow.com.au';

const TOPICS = ['telnet', 'ssh-service', 'http-management'];
const PAGES = ['/', '/guides/', '/guides/first-config-check/', '/guides/cisco-ios-hardening-checklist/', '/guides/automating-network-compliance/', '/topics/', ...TOPICS.map((slug) => `/topics/${slug}/`), '/compare/', '/corpus/', '/changelog/', '/play/', '/ci/', '/about/', '/privacy/', '/legal/', '/community/', '/community/share-config/'];
/** Pages in the sitemap: About stays out while it is noindex (ABOUT_PLACEHOLDER), Share a config while SHARE_CONFIG is off. */
const INDEXED = PAGES.filter((p) => !(ABOUT_PLACEHOLDER && p === '/about/') && !(!SHARE_CONFIG && p === '/community/share-config/'));

/** The data file the build read (`bun run build` writes it before Astro runs). */
const DATA = JSON.parse(readFileSync(join(SITE, 'src', 'data', 'site-data.json'), 'utf8')) as SiteData;
/** The engine the examples and the demo come from: the release with a tag, else a development build (review I1). */
const ENGINE = engineLabel(DATA.build);
const INDEXABLE_RULES = DATA.rules.filter((r) => r.indexable).map((r) => `/rules/${r.id}/`);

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

/** Runs the CLI of the engine the data came from (the workspace unless SENTRIFLOW_ENGINE_ROOT is set) exactly as a user would, on the demo fixture. */
function runCli(format: 'json' | 'human'): { stdout: string; stderr: string } {
  // --no-config: a config file in a parent directory of a checkout is trusted
  // code that can change the rule set; the site build does not load one.
  const proc = Bun.spawnSync(
    // The working directory stays this repo: the CLI refuses files outside its working directory.
    [process.execPath, join(ENGINE_ROOT, 'packages', 'cli', 'index.ts'), '-f', format, '--no-config', FIXTURE],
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

/** Nothing a visitor pastes leaves the page (plan 1b Global Constraints): no network or storage APIs in the playground scripts. */
const PLAY_NETWORK = /\bfetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|importScripts|localStorage|sessionStorage|indexedDB|serviceWorker/;
/** Raised from 8192 for the gutter marks: their popup, the line filter and the roving tab stop (about 1.7 KB gzip). */
// First-run controls and unsupported-format recovery measured under 10 KiB gzip.
const PLAY_UI_GZIP_BUDGET = 10 * 1024;
/** The "Sanitise to share" panel's module, loaded on the first click. */
const PLAY_SHARE_GZIP_BUDGET = 4096;
/** The sanitiser module the engine worker imports on the first sanitise request (ruling A14; tests/browser-bundle.test.ts has the same). */
// Raised from 56,000: the 0.16 masking and parsing fixes add about 2.3 KB gzip to the sanitiser path.
// Raised from 58,000 to 60,000 for 0.17 (about 59,667 B measured): block-starter dispatch, the line decisions
// shared with the incremental parser, the in-word quote masking and the words each statement keeps add about
// 2.6 KB gzip to the sanitiser path.
// Raised from 60,000 to 66,000 for 0.19 (about 65,901 B measured), as in tests/browser-bundle.test.ts: the sanitiser
// reads each line's secret context from the engine's shared secret index.
// Raised from 66,000 to 66,200 for 0.19.1 (about 66,058 B measured), as in tests/browser-bundle.test.ts: the finder
// reads a value spelled like a keyword, a key after an unlisted algorithm or a key number, and Net-SNMP `createUser`.
// Raised from 66,200 to 67,900 (66,058 B measured at 0.19.1), as in tests/browser-bundle.test.ts.
// Raised from 67,900 to 68,700 for the 0.20 masking fixes (68,613 B measured once merged), as in tests/browser-bundle.test.ts.
// Raised from 68,700 to 68,900 (68,883 B measured), as in tests/browser-bundle.test.ts: the sanitiser reads a line with a quote inside a word a
// second way only where the reading can differ, which takes two readers kept in step.
// Raised from 68,900 to 69,100 (69,000 B measured), as in tests/browser-bundle.test.ts: the secret walk's speed work is in
// this chunk too.
// Raised from 69,100 to 69,200 (69,115 B measured) to collect credentials on wrapped RouterOS statements.
// Raised to 69,400 (69,351 B measured) for the line context and equivalent quote-reader optimisations.
// The supported text and continuation readers measured 79,304 B gzip.
// The combined build measured 79,497 B gzip.
// Flat EOS hostname and VRP sysname handling brought the all-vendor sanitiser to 79,606 gzip bytes.
// Allow the IOS SNMP view and IPv4 prefix-list checks in the all-vendor parser.
// FortiOS terminator checks and the EOS and WLC block definitions share this parser.
// The all-vendor EOS, IOS and WLC boundary checks share the document module.
// Include clipped-copy masking and WLC, VRP and NX-OS scope checks.
const SANITIZE_GZIP_BUDGET = 82_200;
/** An engine root from a release before the sanitiser has no sanitiser entry: the playground then has no sanitiser module. */
const HAS_SANITIZER = existsSync(join(ENGINE_ROOT, 'scripts', 'browser-sanitize-entry.ts'));

describe('playground assets (plan 1b Task 3)', () => {
  const PLAY = join(DIST, 'play');
  let assets: PlaygroundAssets;
  let scriptUrls: string[];
  beforeAll(() => {
    // Written by scripts/build-playground.ts, before astro build.
    assets = JSON.parse(readFileSync(join(SITE, 'src', 'data', 'playground-assets.json'), 'utf8')) as PlaygroundAssets;
    scriptUrls = [assets.engine, assets.ui, assets.share, ...(assets.sanitize === undefined ? [] : [assets.sanitize])];
  });

  test('the assets file names the content-hashed scripts: four, or three when the engine root has no sanitiser entry', () => {
    expect(assets.engine).toMatch(/^\/play\/engine\.[0-9a-f]{8}\.js$/);
    expect(assets.ui).toMatch(/^\/play\/play\.[0-9a-f]{8}\.js$/);
    // The share panel is site code: it is built from every engine root, and stays unused without a sanitiser.
    expect(assets.share).toMatch(/^\/play\/share\.[0-9a-f]{8}\.js$/);
    if (HAS_SANITIZER) expect(assets.sanitize).toMatch(/^\/play\/sanitize\.[0-9a-f]{8}\.js$/);
    else expect(assets.sanitize).toBeUndefined();
    expect(Object.keys(assets).sort()).toEqual(HAS_SANITIZER ? ['engine', 'sanitize', 'share', 'ui'] : ['engine', 'share', 'ui']);
    expect(scriptUrls.length).toBe(HAS_SANITIZER ? 4 : 3);
  });

  test('every script is in dist/play/, named by the first 8 hex of its SHA-256, with no stale copies', () => {
    for (const url of scriptUrls) {
      const bytes = readFileSync(join(DIST, url));
      const hash = createHash('sha256').update(bytes).digest('hex').slice(0, 8);
      expect(url.replace(/^.*\.([0-9a-f]{8})\.js$/, '$1')).toBe(hash);
    }
    const scripts = readdirSync(PLAY).filter((f) => f.endsWith('.js')).sort();
    expect(scripts).toEqual(scriptUrls.map((u) => u.replace('/play/', '')).sort());
  });

  test(`the UI script is at most ${PLAY_UI_GZIP_BUDGET} bytes gzip, the share module ${PLAY_SHARE_GZIP_BUDGET}, the sanitiser module ${SANITIZE_GZIP_BUDGET}`, () => {
    const ui = readFileSync(join(DIST, assets.ui));
    const share = readFileSync(join(DIST, assets.share));
    const engine = readFileSync(join(DIST, assets.engine));
    const sanitize = assets.sanitize === undefined ? undefined : readFileSync(join(DIST, assets.sanitize));
    console.log(
      `playground UI: ${ui.length} bytes raw, ${gzipSync(ui).length} gzip; share module: ${share.length} raw, ${gzipSync(share).length} gzip; ` +
        `engine worker: ${engine.length} raw, ${gzipSync(engine).length} gzip; ` +
        (sanitize ? `sanitiser module: ${sanitize.length} raw, ${gzipSync(sanitize).length} gzip` : 'no sanitiser module'),
    );
    expect(gzipSync(ui).length).toBeLessThanOrEqual(PLAY_UI_GZIP_BUDGET);
    expect(gzipSync(share).length).toBeLessThanOrEqual(PLAY_SHARE_GZIP_BUDGET);
    if (sanitize) expect(gzipSync(sanitize).length).toBeLessThanOrEqual(SANITIZE_GZIP_BUDGET);
  });

  test('no script uses the network or browser storage', () => {
    for (const url of scriptUrls) {
      expect({ url, hit: readFileSync(join(DIST, url), 'utf8').match(PLAY_NETWORK)?.[0] ?? null }).toEqual({ url, hit: null });
    }
  });

  test('the engine worker does not hold the sanitiser; the sanitiser module exports sanitizeForShare', () => {
    const engine = readFileSync(join(DIST, assets.engine), 'utf8');
    expect(engine).not.toContain('sfcommunity');
    // The worker's one import() is the sanitiser's; the sanitiser module imports nothing.
    expect(engine.match(/\bimport\(/g)?.length ?? 0).toBe(1);
    if (assets.sanitize === undefined) return;
    const code = readFileSync(join(DIST, assets.sanitize), 'utf8');
    expect(code).toContain('sfcommunity');
    expect(code.match(/\bimport\(/g)).toBeNull();
    expect(code).toMatch(/export\s*\{[^}]*\bas sanitizeForShare\b[^}]*\};?\s*$|export\s*\{\s*sanitizeForShare\s*\};?\s*$/);
  });

  test('one example module per rule with examples: its platform and failing example', () => {
    const withExamples = DATA.rules.filter((r) => r.examples !== undefined);
    expect(withExamples.length).toBeGreaterThan(0);
    const modules = readdirSync(join(PLAY, 'examples')).sort();
    expect(modules).toEqual(withExamples.map((r) => `${r.id}.js`).sort());
    for (const r of withExamples) {
      const ex = r.examples;
      if (!ex) continue;
      expect(readFileSync(join(PLAY, 'examples', `${r.id}.js`), 'utf8')).toBe(
        `export default ${JSON.stringify({ vendor: ex.vendor, text: ex.fail.text })};\n`,
      );
    }
  });

  test('the generated files are git-ignored and untracked', () => {
    const ignored = Bun.spawnSync(['git', '-C', REPO, 'check-ignore', '-q', 'packages/site/public/play/engine.00000000.js']);
    expect(ignored.exitCode).toBe(0);
    const tracked = Bun.spawnSync(['git', '-C', REPO, 'ls-files', 'packages/site/public/play', 'packages/site/src/data']);
    expect(tracked.stdout.toString()).toBe('');
  });

  test('the build fails with a clear message when the engine root has no browser entry', () => {
    const empty = mkdtempSync(join(tmpdir(), 'engine-root-'));
    const r = Bun.spawnSync(['bun', join(SITE, 'scripts', 'build-playground.ts')], {
      cwd: SITE,
      env: { ...process.env, SENTRIFLOW_ENGINE_ROOT: empty },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    expect(r.exitCode).toBe(1);
    expect(r.stderr.toString()).toContain(`${empty} has no scripts/browser-entry.ts`);
  });
  test('an engine root without the sanitiser entry still builds: no sanitiser module, and its name is not in the assets', async () => {
    // A release root from before the sanitiser: the engine's packages and browser entry, nothing else.
    const tmp = mkdtempSync(join(tmpdir(), 'engine-root-'));
    try {
      const root = join(tmp, 'root');
      mkdirSync(join(root, 'scripts'), { recursive: true });
      symlinkSync(join(REPO, 'packages'), join(root, 'packages'));
      symlinkSync(join(REPO, 'scripts', 'browser-entry.ts'), join(root, 'scripts', 'browser-entry.ts'));
      const site = join(tmp, 'site');
      mkdirSync(join(site, 'src'), { recursive: true });
      symlinkSync(join(SITE, 'src', 'play'), join(site, 'src', 'play'));
      const built = await buildPlayground(root, site);
      expect(Object.keys(built).sort()).toEqual(['engine', 'share', 'ui']);
      const written = JSON.parse(readFileSync(join(site, 'src', 'data', 'playground-assets.json'), 'utf8')) as PlaygroundAssets;
      expect(written).toEqual(built);
      const scripts = readdirSync(join(site, 'public', 'play')).filter((f) => f.endsWith('.js')).sort();
      expect(scripts).toEqual([built.engine, built.ui, built.share].map((u) => u.replace('/play/', '')).sort());
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 120_000);
});

// ---------- Playground page (plan 1b Task 4, site design 3.2; rulings C1, C3) ----------

/** The /play/ policy (plan 1b Global Constraints). The meta copy leaves out frame-ancestors, which only works in a header. */
const PLAY_CSP_HEADER =
  "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const PLAY_CSP_META = PLAY_CSP_HEADER.replace("; frame-ancestors 'none'", '');
const SEV_RANK: Record<string, number> = { error: 0, warning: 1, info: 2 };

interface PlayDataJson {
  engineUrl: string;
  sanitizeUrl?: string;
  shareUrl: string;
  shareConfigUrl: string;
  defaultSample: string;
  samples: Array<{ name: string; label: string; vendorId: string; text: string; findings: Array<{ ruleId: string; level: string; line: number; message: string }> }>;
  vendors: Array<{ id: string; name: string; tier: string; deviceFiles?: number }>;
  report: { falseResult: string; bug: string };
}

describe('playground page (plan 1b Task 4)', () => {
  const html = (): string => read('play/index.html');
  const assets = (): PlaygroundAssets =>
    JSON.parse(readFileSync(join(SITE, 'src', 'data', 'playground-assets.json'), 'utf8')) as PlaygroundAssets;
  const sample = DATA.playground.samples.find((s) => s.name === DATA.playground.defaultSample);
  if (!sample) throw new Error(`default sample ${DATA.playground.defaultSample} is not in the site data`);
  const playData = (): PlayDataJson => {
    const m = html().match(/<script type="application\/json" id="play-data">([\s\S]*?)<\/script>/);
    return JSON.parse(m?.[1] ?? 'null') as PlayDataJson;
  };

  test('the PLAYGROUND and CI_PAGE flags are on (the CI page exists, Task 9)', () => {
    expect(PLAYGROUND).toBe(true);
    expect(CI_PAGE).toBe(true);
  });

  test.each(['index.html', 'play/index.html'])('%s meta CSP: first element after the charset, connect-src none, worker-src self, no frame-ancestors', (file) => {
    const page = read(file);
    const head = page.slice(0, page.indexOf('</head>'));
    expect(head).toMatch(new RegExp(`^<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${PLAY_CSP_META.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}">`, 'i'));
    const meta = decode(page.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)?.[1] ?? '');
    expect(meta).toBe(PLAY_CSP_META);
    expect(meta).toContain("connect-src 'none'");
    expect(meta).toContain("worker-src 'self'");
    expect(meta).not.toContain('frame-ancestors');
  });

  test('no other page carries a meta CSP (the header is the site policy)', () => {
    const others = htmlFiles().filter((f) => !['index.html', join('play', 'index.html')].includes(relative(DIST, f)) && readFileSync(f, 'utf8').includes('http-equiv="Content-Security-Policy"'));
    expect(others.map((f) => relative(DIST, f))).toEqual([]);
  });

  test('_headers: home and playground blocks remove the site policy and set the playground one with frame-ancestors', () => {
    const lines = read('_headers').split(/\r?\n/);
    for (const path of ['/', '/index.html', '/play/*', '/play/']) {
      const start = lines.findIndex((l) => l.trim() === path);
      expect(start).toBeGreaterThan(-1);
      const block: string[] = [];
      for (const l of lines.slice(start + 1)) {
        if (!/^\s+\S/.test(l)) break;
        block.push(l.trim());
      }
      expect(block).toEqual(['! Content-Security-Policy', `Content-Security-Policy: ${PLAY_CSP_HEADER}`]);
    }
    expect(PLAY_CSP_HEADER).toContain("frame-ancestors 'none'");
  });

  test('title, description (site design 6.1) and the canonical /play/', () => {
    const page = html();
    expect(decode(page.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '')).toBe('Playground: check a network config in your browser | SentriFlow');
    expect(decode(page.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '')).toBe(
      'Paste a Cisco, Juniper, Arista or Palo Alto config and see the findings. Runs entirely in your browser; nothing is uploaded.',
    );
    expect(page).toContain(`<link rel="canonical" href="${ORIGIN}/play/">`);
    expect(page).not.toContain('<meta name="robots"');
  });

  test('heading, lede, privacy note and "How to verify that" with its four steps', () => {
    const page = html();
    const h1s = page.match(/<h1[\s>][\s\S]*?<\/h1>/g) ?? [];
    expect(h1s.map((h) => decode(h).trim())).toEqual(["Paste a config. See what's wrong with it."]);
    expect(decode(page)).toContain('The SentriFlow engine and all of its rules, running in this browser tab.');
    const privacy = between(page, /<div class="proof" id="privacy">/, '</details>');
    expect(privacy).toMatch(/<svg[^>]*aria-hidden="true"/);
    expect(decode(privacy).replace(/\s+/g, ' ')).toContain(
      "Nothing you paste leaves this page. The playground loads its engine from this site and checks your config locally. Browser policy (connect-src 'none') blocks it from sending requests with your config.",
    );
    const verify = between(page, /<details id="verify">/, '</details>');
    expect(decode(verify.match(/<summary>([\s\S]*?)<\/summary>/)?.[1] ?? '')).toBe('How to verify that');
    expect([...verify.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? ''))).toEqual([
      "Open your browser's developer tools and go to the Network tab.",
      'Wait for the engine to load. Paste a config and press Check config. The check makes no network requests.',
      'In the Network tab, select the page itself and read the content-security-policy response header.',
      'Or turn off your network connection after the page has loaded. It keeps working.',
    ]);
  });

  test('Sample select: the 7 samples in order, the default selected, then "None (my own config)"', () => {
    const select = between(html(), /<select id="sample"[^>]*>/, '</select>');
    const options = [...select.matchAll(/<option value="([^"]*)"( selected)?>([^<]*)<\/option>/g)].map((m) => ({ value: m[1], selected: Boolean(m[2]), label: decode(m[3] ?? '') }));
    expect(options).toEqual([
      ...DATA.playground.samples.map((s) => ({ value: s.name, selected: s.name === DATA.playground.defaultSample, label: s.label })),
      { value: '', selected: false, label: 'None (my own config)' },
    ]);
    expect(DATA.playground.samples.length).toBe(7);
  });

  test('Platform select: "Auto-detect" first, then Tier 1 and Experimental groups in vendors order', () => {
    const select = between(html(), /<select id="vendor"[^>]*>/, '</select>');
    const first = select.match(/^\s*<option value="" selected>([^<]*)<\/option>/);
    expect(decode(first?.[1] ?? '')).toBe(`Auto-detect: ${DATA.vendors.find((v) => v.id === sample.vendorId)?.name ?? '?'}`);
    const groups = [...select.matchAll(/<optgroup label="([^"]+)">([\s\S]*?)<\/optgroup>/g)].map((m) => ({
      label: m[1],
      ids: [...(m[2] ?? '').matchAll(/<option value="([^"]+)">/g)].map((o) => o[1]),
    }));
    expect(groups).toEqual([
      { label: 'Tier 1', ids: DATA.vendors.filter((v) => v.tier === 'tier1').map((v) => v.id) },
      { label: 'Experimental', ids: DATA.vendors.filter((v) => v.tier === 'experimental').map((v) => v.id) },
    ]);
  });

  test('Check button with its shortcut (hidden until the page script runs), and the <noscript> note', () => {
    const page = html();
    expect(page).toMatch(/<button class="btn btn-primary" id="check" type="button" hidden>Check config <kbd>Ctrl\/⌘\+Enter<\/kbd><\/button>/);
    const note = page.match(/<noscript>([\s\S]*?)<\/noscript>/)?.[1] ?? '';
    expect(decode(note).trim()).toBe(
      'The playground needs JavaScript to check your own config. The CLI gives the same results: npm install -g @sentriflow/cli.',
    );
    expect(note).toContain('<code>npm install -g @sentriflow/cli</code>');
  });

  test('editor: textarea attributes, the default sample text, a gutter with every line and the worst severity per line', () => {
    const page = html();
    const ta = page.match(/<textarea([^>]*)>([\s\S]*?)<\/textarea>/);
    const attrs = ta?.[1] ?? '';
    for (const a of ['id="cfg"', 'wrap="off"', 'spellcheck="false"', 'autocapitalize="off"', 'autocomplete="off"', 'aria-labelledby="ed-h"', 'aria-describedby="privacy"']) {
      expect(attrs).toContain(a);
    }
    const text = sample.text.replace(/\n$/, '');
    expect(decode(ta?.[2] ?? '')).toBe(text);
    const n = text.split('\n').length;
    const gutter = between(page, /<div class="gutter" aria-hidden="true">/, '</div>');
    const spans = [...gutter.matchAll(/<span(?: class="([ewn])")?>(\d+)<\/span>/g)];
    expect(spans.map((m) => Number(m[2]))).toEqual(Array.from({ length: n }, (_, i) => i + 1));
    const cls: Record<string, string> = { error: 'e', warning: 'w', info: 'n' };
    const worst = new Map<number, string>();
    for (const f of sample.findings) {
      const prev = worst.get(f.line);
      if (prev === undefined || (SEV_RANK[f.level] ?? 9) < (SEV_RANK[prev] ?? 9)) worst.set(f.line, f.level);
    }
    expect(new Map(spans.filter((m) => m[1]).map((m) => [Number(m[2]), m[1]]))).toEqual(new Map([...worst].map(([l, lv]) => [l, cls[lv] ?? '?'])));
    expect(decode(between(page, /<div class="status">/, '</div>').replace(/></g, '> <')).replace(/\s+/g, ' ').trim()).toBe(`Checked ${n} lines Stays in this tab`);
    expect(decode(page)).toContain(`${n} lines · ${DATA.vendors.find((v) => v.id === sample.vendorId)?.name ?? '?'} (detected)`);
  });

  test('the prerendered findings equal the default sample\'s, by severity then line', () => {
    const page = html();
    const list = between(page, /<ol class="findings"[^>]*>/, '</ol>');
    const shown = [...list.matchAll(/<li class="f" data-rule="([^"]+)" data-level="([^"]+)" data-line="(\d+)">[\s\S]*?<p class="f-msg">([\s\S]*?)<\/p>/g)].map((m) => ({
      ruleId: m[1],
      level: m[2],
      line: Number(m[3]),
      message: decode(m[4] ?? ''),
    }));
    const expected = sample.findings
      .map((f, i) => ({ f, i }))
      .sort((a, b) => (SEV_RANK[a.f.level] ?? 9) - (SEV_RANK[b.f.level] ?? 9) || a.f.line - b.f.line || a.i - b.i)
      .map(({ f }) => ({ ruleId: f.ruleId, level: f.level, line: f.line, message: findingMessage(f.ruleId, f.message) }));
    expect(shown).toEqual(expected);
    expect(sample.findings.length).toBeGreaterThan(0);
  });

  test('findings region: live region, focusable heading with the counts, "Show" filters, "line N" buttons', () => {
    const page = html();
    const c = { error: 0, warning: 0, info: 0 } as Record<string, number>;
    for (const f of sample.findings) c[f.level] = (c[f.level] ?? 0) + 1;
    const p = (k: number, w: string): string => `${k} ${w}${k === 1 ? '' : 's'}`;
    const summary = `${p(sample.findings.length, 'finding')}: ${p(c['error'] ?? 0, 'error')}, ${p(c['warning'] ?? 0, 'warning')}, ${c['info'] ?? 0} info`;
    expect(decode(page.match(/<h2 id="res-h" tabindex="-1">([\s\S]*?)<\/h2>/)?.[1] ?? '')).toBe(summary);
    expect(page).toMatch(/<p class="sr" id="play-live" role="status"><\/p>/);
    const filters = between(page, /<div class="filters" role="group" aria-label="Show">/, '</div>');
    expect([...filters.matchAll(/<input type="checkbox" name="show" value="(\w+)" checked>/g)].map((m) => m[1])).toEqual(['error', 'warning', 'info']);
    expect(decode(filters.replace(/></g, '> <')).replace(/\s+/g, ' ').trim()).toBe(`error (${c['error']}) warning (${c['warning']}) info (${c['info']})`);
    const buttons = [...page.matchAll(/<button type="button" class="f-line" data-goto="(\d+)" aria-label="Go to line (\d+) in the editor">line (\d+)<\/button>/g)];
    expect(buttons.length).toBe(sample.findings.filter((f) => f.line > 0).length);
    for (const b of buttons) expect(b[1] === b[2] && b[2] === b[3]).toBe(true);
  });

  test('every rule link opens in a new tab, marked with ↗ and the hidden "opens in a new tab"', () => {
    const links = [...html().matchAll(/<a class="f-rule"([^>]*)>([\s\S]*?)<\/a>/g)];
    expect(links.length).toBe(sample.findings.length);
    for (const m of links) {
      const id = decode((m[2] ?? '').replace(/<span[\s\S]*$/, '')).trim();
      expect(m[1]).toBe(` href="/rules/${id}/" target="_blank"`);
      expect(m[2]).toContain('<span aria-hidden="true"> ↗</span><span class="sr"> (opens in a new tab)</span>');
      expect(existsSync(join(DIST, 'rules', id, 'index.html'))).toBe(true);
    }
  });

  test('"Run this on a whole directory": the install command and "Add it to CI" (the CI page)', () => {
    const next = between(html(), /<div class="next">/, '</section>');
    expect(decode(next)).toContain('Run this on a whole directory.');
    expect(next).toContain('<code>npm install -g @sentriflow/cli</code>');
    expect(next).toContain('data-copy="npm install -g @sentriflow/cli"');
    const ci = next.match(/<a class="([^"]+)" href="([^"]+)">Add it to CI<\/a>/);
    expect(ci?.slice(1)).toEqual(['more', '/ci/']);
  });

  test('the only executable script is the UI module; the engine URL is only in #play-data (ruling C1); no /copy.js', () => {
    const page = html();
    const { engine, ui } = assets();
    const scripts = [...page.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
    const executable = scripts.filter((m) => !/\stype="application\/(?:ld\+)?json"/.test(m[1] ?? ''));
    expect(executable.map((m) => [(m[1] ?? '').trim(), (m[2] ?? '').trim()])).toEqual([[`type="module" src="${ui}"`, '']]);
    expect(page).not.toContain('/copy.js');
    expect(page).not.toContain('modulepreload');
    expect(page.split(engine).length - 1).toBe(1);
    expect(playData().engineUrl).toBe(engine);
  });

  test('the sanitiser module URL is only in #play-data, and only when the build made the module', () => {
    const page = html();
    const { sanitize } = assets();
    if (sanitize === undefined) {
      expect(playData().sanitizeUrl).toBeUndefined();
      expect(page).not.toContain('/play/sanitize.');
      return;
    }
    expect(playData().sanitizeUrl).toBe(sanitize);
    expect(page.split(sanitize).length - 1).toBe(1);
  });

  // the "Sanitise to share" panel.
  const ISSUE_FORM = 'https://github.com/sentriflow/sentriflow/issues/new?template=share-config.yml';

  test('the hidden "Sanitise to share" button next to Check, and the empty hidden share panel after the editor', () => {
    const page = html();
    expect(page).toMatch(
      /<button class="btn btn-primary" id="check" type="button" hidden>Check config <kbd>Ctrl\/⌘\+Enter<\/kbd><\/button>\s*<button class="btn btn-quiet" id="sanitise" type="button" hidden>Sanitise to share<\/button>/,
    );
    expect(page).toMatch(/<details class="play-warn" id="play-dir-warn" hidden><\/details>\s*<section class="share" id="share" aria-labelledby="share-h" hidden><\/section>/);
    // aria-labelledby points at the heading the panel module writes; there is none in the static page.
    expect(page).not.toContain('id="share-h"');
  });

  test('the share module URL is only in #play-data; the contribute address is there only with SHARE_CONFIG (ruling C2)', () => {
    const page = html();
    const d = playData();
    expect(d.shareUrl).toBe(assets().share);
    expect(page.split(assets().share).length - 1).toBe(1);
    expect(SHARE_CONFIG).toBe(true); // turned on once 0.12.0 carried the sanitiser
    expect(siteLinks.shareConfig).toBe(ISSUE_FORM);
    expect(d.shareConfigUrl).toBe(SHARE_CONFIG ? ISSUE_FORM : '');
  });

  test('the contribute link is not in the static HTML (ruling B12): no <a> has the issue-form address', () => {
    const anchors = [...html().matchAll(/<a\b[^>]*\shref="([^"]*)"/g)].map((m) => decode(m[1] ?? ''));
    expect(anchors.length).toBeGreaterThan(0);
    expect(anchors.filter((h) => h === ISSUE_FORM || h.includes('template=share-config'))).toEqual([]);
    expect(decode(html())).not.toContain('Contribute this config');
  });

  test('#play-data parses: the 7 samples, the default, and every platform with its tier (for ?vendor=, ruling C3)', () => {
    const d = playData();
    expect(d.samples.length).toBe(7);
    expect(d.samples).toEqual(DATA.playground.samples);
    expect(d.defaultSample).toBe(DATA.playground.defaultSample);
    expect(d.vendors).toEqual(
      DATA.vendors.map((v) => ({ id: v.id, name: v.name, tier: v.tier, ...(v.corpus ? { deviceFiles: v.corpus.deviceFiles } : {}) })),
    );
    // Every Tier 1 platform has its sample, so /play/?vendor=<id> can load it.
    for (const v of DATA.vendors.filter((x) => x.tier === 'tier1')) expect(d.samples.some((s) => s.vendorId === v.id)).toBe(true);
    // The "report it" links of the Experimental banner (a false result) and the time-out and crash errors (a bug).
    expect(d.report).toEqual({
      falseResult: 'https://github.com/sentriflow/sentriflow/issues/new?template=false_result.yml',
      bug: 'https://github.com/sentriflow/sentriflow/issues/new?template=bug_report.yml',
    });
  });

  test('the page script\'s slots (plan 1b Task 7): banners and messages before the list, the platform error, parser warnings, the placeholder', () => {
    const page = html();
    expect(page).toMatch(/<p class="sr" id="play-live" role="status"><\/p>\s*<div class="play-msgs" id="play-msgs"><\/div>\s*<ol class="findings" id="findings"/);
    expect(page).toContain('<p class="field-err" id="vendor-err" hidden>Choose the platform: it could not be detected from the config.</p>');
    expect(page).toContain('<details class="play-warn" id="play-warn" hidden></details>');
    expect(page).toContain('placeholder="Paste the output of show running-config, show configuration, or a config file."');
  });

  test('the header marks Playground current; the mobile quick link is not shown on the playground itself', () => {
    expect(navCurrent(html())).toEqual(['/play/']);
    expect(html()).not.toContain('class="head-quick"');
  });

  test('the playground has a share image', () => {
    expect(html()).toContain(`<meta property="og:image" content="${ORIGIN}/og/play.png">`);
    expect(existsSync(join(DIST, 'og', 'play.png'))).toBe(true);
  });

  test('one playground link per vendor page: a sample from the header, or the platform from "Check a config"', () => {
    for (const v of DATA.vendors) {
      const page = read(`vendors/${v.id}/index.html`);
      const sample = DATA.playground.samples.find((s) => s.vendorId === v.id);
      const links = [...page.matchAll(/href="(\/play\/\?[^"]*)"/g)].map((m) => m[1]);
      if (v.tier === 'tier1') expect({ id: v.id, sample: sample !== undefined }).toEqual({ id: v.id, sample: true });
      if (!PLAYGROUND) {
        expect({ id: v.id, links }).toEqual({ id: v.id, links: [] });
      } else if (sample) {
        expect({ id: v.id, links }).toEqual({ id: v.id, links: [`/play/?sample=${sample.name}`] });
      } else {
        expect({ id: v.id, links }).toEqual({ id: v.id, links: [`/play/?vendor=${v.id}`] });
        const link = page.match(/<a class="btn btn-quiet" href="\/play\/\?vendor=[^"]+">([^<]+)<\/a>/);
        expect(link?.[1]).toBe(`Check a ${v.shortName} config in the playground`);
      }
    }
  });

  test('a Tier 1 vendor page leads with its synthetic sample; Cisco IOS also links the hardening checklist', () => {
    for (const v of DATA.vendors) {
      const header = between(read(`vendors/${v.id}/index.html`), /<header>/, '</header>');
      const sample = DATA.playground.samples.find((s) => s.vendorId === v.id);
      expect({ id: v.id, cta: header.includes(`href="/play/?sample=${sample?.name ?? '?'}">Try a synthetic ${v.shortName} config</a>`) }).toEqual({
        id: v.id,
        cta: PLAYGROUND && sample !== undefined,
      });
    }
    const ios = read('vendors/cisco-ios/index.html');
    expect(ios).toContain('href="/play/?sample=cisco-ios-edge"');
    expect(ios).toContain('href="/guides/cisco-ios-hardening-checklist/"');
  });

  test('every playground sample uses documentation addresses and placeholder secrets only', () => {
    expect(DATA.playground.samples.find((s) => s.name === 'cisco-ios-edge')?.text).toContain('hostname edge-rtr-01');
    for (const { name, text } of DATA.playground.samples) {
      // Masks, the default route and the loopback range (Cumulus's management VRF) are not addresses of a network.
      const addresses = [...text.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)]
        .map((m) => m[0])
        .filter((a) => !/^(?:255\.|0\.0\.0\.0$|127\.)/.test(a));
      expect({ name, some: addresses.length > 0 }).toEqual({ name, some: true });
      for (const a of addresses) expect({ name, a, doc: /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(a) }).toEqual({ name, a, doc: true });
      for (const a of text.match(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi) ?? []) {
        expect({ name, a, doc: /^2001:db8:/i.test(a) }).toEqual({ name, a, doc: true });
      }
      // Cleartext secrets are the two placeholders; hashed ones are visibly fake.
      for (const m of text.matchAll(/\b(?:password|secret)(?: \d)? (\S+)/g)) {
        const value = (m[1] ?? '').replace(/^['"]|['"]$/g, '');
        expect({ name, value, ok: ['Example-Key-1', 'S3cret-Example'].includes(value) || value.includes('FAKEHASH') }).toEqual({ name, value, ok: true });
      }
      expect({ name, winter: text.includes('Winter2024') }).toEqual({ name, winter: false });
    }
  });

  test('"Open in the playground" only on rule pages whose rule has an example (ruling C5a)', () => {
    for (const rule of DATA.rules) {
      const links = [...rulePage(rule.id).matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([^<]*)<\/a>/g)]
        .filter(([, href, label]) => href?.startsWith('/play/?') || label === 'Open in the playground')
        .map(([, href, label]) => [href, label]);
      const expected = rule.examples ? [[`/play/?rule=${rule.id}`, 'Open in the playground']] : [];
      expect({ id: rule.id, links }).toEqual({ id: rule.id, links: expected });
    }
  });
});

describe('home page', () => {
  test('the fleet example distinguishes peer agreement from approved policy', () => {
    const html = read('index.html');
    const section = between(html, /<section[^>]*id="configuration-consistency"/, '</section>');
    expect(html).toContain('href="#configuration-consistency"');
    expect(section).toContain('Two of three switches use <code>192.0.2.10</code>');
    expect(section).toContain('The network team chooses <code>192.0.2.11</code>');
    expect(section).toContain('1 match · 2 differ');
    expect(section).toContain('Policy exit code <code>1</code>');
    expect(section).toContain('<a class="btn btn-primary" href="https://docs.sentriflow.com.au/guides/fleet-policy/">Follow the fleet policy tutorial</a>');
  });

  test('canonical tag and a single h1 with the headline', () => {
    const html = read('index.html');
    expect(html).toContain(`<link rel="canonical" href="${ORIGIN}/">`);
    const h1s = html.match(/<h1[\s>][\s\S]*?<\/h1>/g) ?? [];
    expect(h1s.length).toBe(1);
    expect(decode(h1s[0] ?? '').trim()).toBe('A linter for network device configs.');
    const intro = html.slice(0, html.indexOf('id="sample"'));
    expect(intro).toContain('SentriFlow checks router, switch and firewall configurations');
    expect(intro).toContain('line number');
    expect(intro).toContain('href="#install"');
    expect(intro).toContain('Apache-2.0');
    expect(html.indexOf('id="sample"')).toBeLessThan(html.indexOf('id="cfg"'));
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
    for (const m of html.matchAll(/<span class="([ewn])">(\d+)<\/span>/g)) {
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
    // Exactly the indexable pages (the catalogue included): no noindex rule page (unfinished or removed) is listed.
    // Framework pages only for published frameworks, with their index (plan 1C Task 12).
    const published = DATA.frameworks.filter((f) => f.published).map((f) => `/frameworks/${f.slug}/`);
    const frameworks = published.length > 0 ? ['/frameworks/', ...published] : [];
    expect(locs.sort()).toEqual(
      [...INDEXED, '/rules/', '/vendors/', ...DATA.vendors.map((v) => `/vendors/${v.id}/`), ...INDEXABLE_RULES, ...frameworks].map((p) => `${ORIGIN}${p}`).sort(),
    );
    expect(INDEXABLE_RULES.length).toBeGreaterThan(0);
  });

  test('About is noindex exactly while it shows the placeholder', () => {
    const html = read('about/index.html');
    const noindex = html.includes('<meta name="robots" content="noindex">');
    const placeholder = decode(html).includes('to be supplied');
    expect({ noindex, placeholder }).toEqual({ noindex: ABOUT_PLACEHOLDER, placeholder: ABOUT_PLACEHOLDER });
  });

  test('Share a config is noindex exactly while SHARE_CONFIG is off', () => {
    const html = read('community/share-config/index.html');
    expect(html.includes('<meta name="robots" content="noindex">')).toBe(!SHARE_CONFIG);
  });

  test('About describes only the open-source project', () => {
    const text = decode(read('about/index.html')).toLowerCase();
    for (const word of ['hosted', 'saas', 'subscription']) {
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
      '/portal / 301',
      '/portal/* / 301',
      '/customer / 301',
      '/customer/* / 301',
      '/pricing /about/ 301',
      '/pricing/ /about/ 301',
      '/discord https://github.com/sentriflow/sentriflow/discussions 302',
      '/github https://github.com/sentriflow/sentriflow 302',
      '/vscode https://marketplace.visualstudio.com/items?itemName=sentriflow.sentriflow-vscode 302',
      '/rules /rules/ 301',
      '/vendors /vendors/ 301',
      '/sitemap.xml /sitemap-index.xml 301',
    ]) {
      expect(lines).toContain(want);
    }
  });

  test('every internal redirect target is a page the build produces, and no source shadows one', () => {
    const rules = read('_redirects')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith('/'))
      .map((l) => l.split(/\s+/));
    expect(rules.length).toBeGreaterThan(0);
    const isFile = (p: string): boolean => existsSync(p) && statSync(p).isFile();
    // Every address the build serves: "/x/index.html" also as "/x/".
    const served: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else {
          const url = `/${relative(DIST, full).split(/[\\/]/).join('/')}`;
          served.push(url, ...(url.endsWith('/index.html') ? [url.slice(0, -'index.html'.length)] : []));
        }
      }
    };
    walk(DIST);
    for (const [from = '', to = '', status = ''] of rules) {
      expect({ from, status: ['301', '302'].includes(status) }).toEqual({ from, status: true });
      // A splat source ("/x/*") shadows every built address under its prefix; an exact one, the page it names.
      const shadowed = from.endsWith('*') ? served.filter((u) => u.startsWith(from.slice(0, -1))) : served.filter((u) => u === from);
      expect({ from, shadowed }).toEqual({ from, shadowed: [] });
      if (/^https?:\/\//.test(to)) continue;
      expect({ from, to, built: to.startsWith('/') && isFile(join(DIST, pageFile(to))) }).toEqual({ from, to, built: true });
    }
  });

  test('the old pricing address lands on a page that says SentriFlow is free and open source', () => {
    const lines = read('_redirects').split(/\r?\n/).map((l) => l.trim());
    expect(lines).toContain('/pricing /about/ 301');
    // The paragraph opens the page, so the redirect needs no fragment.
    const first = decode(read('about/index.html').match(/<h1>About SentriFlow<\/h1>\s*<p>([\s\S]*?)<\/p>/)?.[1] ?? '').replace(/\s+/g, ' ');
    expect(first).toContain('SentriFlow is free and open source under the Apache-2.0 licence.');
    expect(first).toContain('Every rule is included');
    expect(first).toContain('No SentriFlow account or sign-up is needed');
  });

  test('_redirects no longer sends rule addresses to the docs', () => {
    const text = read('_redirects');
    expect(text).not.toContain('docs.sentriflow.com.au/rules');
    expect(text).not.toMatch(/^\/rules\/\*/m);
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

  // Ruling C6: the words are banned in site prose. Config text and engine output
  // in <pre>/<code> (`$9$` secrets, for example) are not prose, so they are left out.
  test('has no banned words (prices, accounts, compliance claims, CVSS, "<level> severity")', () => {
    expect(bannedWordHits(DIST)).toEqual([]);
  });

  test('the banned-word patterns catch prices and severity words but not config secrets', () => {
    const price = /[$€£]\s?\d[\d,]*(?:\.\d+)?(?![\w$])/;
    expect(price.test('only $9 a month')).toBe(true);
    expect(price.test('$1,200.00')).toBe(true);
    expect(price.test('$9$abc$def')).toBe(false);
    expect(/\b(?:critical|high|medium|low)[- ]severity\b/i.test('a High severity finding')).toBe(true);
    expect(/\b(?:critical|high|medium|low)[- ]severity\b/i.test('the critical IP address')).toBe(false);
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
        // Data blocks (structured data, the playground's #play-data) are not executed, so the CSP does not apply to them.
        if (/\stype="application\/(?:ld\+)?json"/.test(m[1] ?? '')) continue;
        expect({ name, src: /\ssrc="\/[^"]+\.js"/.test(m[1] ?? ''), body: (m[2] ?? '').trim() }).toEqual({
          name,
          src: true,
          body: '',
        });
      }
    }
  });

  test('client JavaScript: content pages load only the 1 KB copy button; /play/ only its UI module (ruling C1)', () => {
    const ui = (JSON.parse(readFileSync(join(SITE, 'src', 'data', 'playground-assets.json'), 'utf8')) as { ui: string }).ui;
    const scripts = new Set<string>();
    for (const file of files()) {
      const srcs = [...readFileSync(file, 'utf8').matchAll(/<script\b[^>]*\ssrc="([^"]+)"/g)].map((m) => m[1] ?? '');
      if (['index.html', join('play', 'index.html')].includes(relative(DIST, file))) expect(srcs).toEqual([ui]);
      else srcs.forEach((src) => scripts.add(src));
    }
    expect([...scripts]).toEqual(['/copy.js']);
    expect(statSync(join(DIST, 'copy.js')).size).toBeLessThanOrEqual(1024);
  });

  test('every internal link resolves to a built file, an anchor, or a redirect', () => {
    expect(brokenLinks(DIST)).toEqual([]);
  });
});

// ---------- Rule pages (Task 9) ----------

const MIN_FILES = DATA.corpus.minFilesForRate;
const CAVEAT = 'The corpus is public lab and example configurations, not production networks.';
const ALLOWED = new Set(
  'html head meta title link script body svg symbol path circle use a header nav main footer section article aside div span p h1 h2 h3 ol ul li dl dt dd pre code figure figcaption details summary table caption thead tbody tr th td meter strong em br button'.split(' '),
);

function rulePage(id: string): string {
  return read(`rules/${id}/index.html`);
}

function ruleData(id: string): SiteRule {
  const r = DATA.rules.find((x) => x.id === id);
  if (!r) throw new Error(`no rule ${id} in the site data`);
  return r;
}

/** The inner HTML of the first element matching `open` up to its closing tag (no nesting of the same tag inside). */
function between(html: string, open: RegExp, close: string): string {
  const m = open.exec(html);
  if (!m) return '';
  const start = m.index + m[0].length;
  const end = html.indexOf(close, start);
  return end < 0 ? '' : html.slice(start, end);
}

function section(html: string, id: string): string {
  return between(html, new RegExp(`<section[^>]*aria-labelledby="${id}"[^>]*>`), '</section>');
}

function h2s(html: string): string[] {
  const body = between(html, /<article class="rule-body"[^>]*>/, '</article>');
  return [...body.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => decode(m[1] ?? '').trim());
}

/** Section order (site design 3.4) for this build's data: shared with frameworks-build.test.ts. */
function expectedH2s(r: SiteRule): string[] {
  return expectedRuleH2s(r, DATA.frameworks);
}

function jsonLdBlocks(html: string): string[] {
  return [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => m[1] ?? '');
}

// An indexable rule for Cisco IOS only: the title test below expects "(Cisco IOS)".
const r = DATA.rules.find((x) => x.indexable && x.vendors.length === 1 && x.vendors[0] === 'cisco-ios');
if (!r) throw new Error('no indexable Cisco IOS rule in the site data (Task 5 guarantees one)');

describe('related controls (plan 1C Task 11)', () => {
  test('a framework is published only with FRAMEWORKS_PUBLISHED on and at least five related rules (preflight A7)', () => {
    expect(DATA.frameworks.map((f) => f.slug)).toEqual(['nist-csf', 'pci-dss', 'cis']);
    for (const f of DATA.frameworks) {
      expect({ slug: f.slug, published: f.published }).toEqual({ slug: f.slug, published: FRAMEWORKS_PUBLISHED && REVIEWED_FRAMEWORKS.includes(f.slug) && f.ruleCount >= 5 });
    }
  });

  test('rule pages show the related controls of published frameworks only, and link only published framework pages', () => {
    // The data carries the refs either way; the pages show them once the sample of mappings has been reviewed (0022 §5).
    expect(DATA.rules.filter((x) => x.frameworks.length > 0).length).toBeGreaterThan(0);
    expect(relatedControlsProblems(DIST, DATA)).toEqual([]);
  });

  test('pages expose the related controls UI and link /frameworks/ exactly when FRAMEWORKS_PUBLISHED is on (the other state: frameworks-build.test.ts)', () => {
    const hits = frameworkUiFiles(DIST);
    if (FRAMEWORKS_PUBLISHED) expect(hits.length).toBeGreaterThan(0);
    else expect(hits.map((f) => relative(DIST, f))).toEqual([]);
  });
});

describe('framework pages (plan 1C Task 12)', () => {
  test('dist/ has the framework pages, the footer link and the sitemap entries exactly when FRAMEWORKS_PUBLISHED is on', () => {
    // Every framework has at least five rules, so the flag alone decides (preflight A7).
    expect(DATA.frameworks.every((f) => f.ruleCount >= 5)).toBe(true);
    expect(existsSync(join(DIST, 'frameworks', 'index.html'))).toBe(FRAMEWORKS_PUBLISHED);
    for (const f of DATA.frameworks) expect({ slug: f.slug, page: existsSync(join(DIST, 'frameworks', f.slug, 'index.html')) }).toEqual({ slug: f.slug, page: FRAMEWORKS_PUBLISHED });
    expect(read('index.html').includes('<a href="/frameworks/">Frameworks</a>')).toBe(FRAMEWORKS_PUBLISHED);
    expect(sitemapEntries(DIST).some((e) => e.loc.startsWith(`${ORIGIN}/frameworks/`))).toBe(FRAMEWORKS_PUBLISHED);
  });

  test('what dist/ has of them is right for its data: pages, index, disclaimer, rows, wording, footer, sitemap', () => {
    expect(frameworkPagesProblems(DIST, DATA, REPO)).toEqual([]);
  });

  test('the SITE_FRAMEWORKS_PUBLISHED override works both ways, and anything else leaves the default (preflight B12)', () => {
    const flag = (value: string | undefined): string => {
      const env: Record<string, string | undefined> = { ...process.env, SITE_FRAMEWORKS_PUBLISHED: value };
      if (value === undefined) delete env['SITE_FRAMEWORKS_PUBLISHED'];
      const r = Bun.spawnSync([process.execPath, '-e', "import { FRAMEWORKS_PUBLISHED } from './src/lib/flags.mjs'; console.log(FRAMEWORKS_PUBLISHED)"], { cwd: SITE, env, stdout: 'pipe', stderr: 'pipe' });
      return r.stdout.toString().trim();
    };
    const fallback = flag(undefined);
    expect(['true', 'false']).toContain(fallback);
    expect([flag('1'), flag('0'), flag('yes'), flag('')]).toEqual(['true', 'false', fallback, fallback]);
  });
});

describe('rule pages', () => {
  test('every active rule id has a page', () => {
    const missing = DATA.rules.filter((x) => !existsSync(join(DIST, 'rules', x.id, 'index.html'))).map((x) => x.id);
    expect(missing).toEqual([]);
  });

  test('an indexable page: no robots meta, canonical, one H1 with id and title, H2s in order', () => {
    const html = rulePage(r.id);
    expect(html).not.toContain('name="robots"');
    expect(html).toContain(`<link rel="canonical" href="${ORIGIN}/rules/${r.id}/">`);
    const h1s = html.match(/<h1[\s>][\s\S]*?<\/h1>/g) ?? [];
    expect(h1s.length).toBe(1);
    const h1 = decode(h1s[0] ?? '');
    expect(h1).toContain(r.id);
    expect(h1).toContain(r.title ?? '\u0000');
    expect(h2s(html)).toEqual(expectedH2s(r));
  });

  test('every page has its sections in the fixed order, and no H3 without an H2', () => {
    for (const x of DATA.rules) {
      const html = rulePage(x.id);
      expect({ id: x.id, h2: h2s(html) }).toEqual({ id: x.id, h2: expectedH2s(x) });
    }
  });

  test('unfinished pages are noindex, follow; indexable pages are not', () => {
    for (const x of DATA.rules) {
      const noindex = rulePage(x.id).includes('<meta name="robots" content="noindex, follow">');
      expect({ id: x.id, noindex }).toEqual({ id: x.id, noindex: !x.indexable });
    }
  });

  test('"What SentriFlow reports" equals the failing example findings, and fails.cfg marks those lines', () => {
    for (const x of DATA.rules.filter((y) => y.indexable)) {
      const fail = section(rulePage(x.id), 'fail');
      const shown = [...fail.matchAll(/<li class="f"[^>]*data-level="([^"]+)" data-line="(\d+)"/g)].map((m) => ({
        line: Number(m[2]),
        level: m[1],
      }));
      const want = (x.examples?.fail.findings ?? []).map((f) => ({ line: f.line, level: f.level }));
      expect({ id: x.id, shown }).toEqual({ id: x.id, shown: want });

      const rank: Record<string, number> = { info: 1, warning: 2, error: 3 };
      const cls: Record<string, string> = { error: 'e', warning: 'w', info: 'n' };
      const worst = new Map<number, string>();
      for (const f of x.examples?.fail.findings ?? []) {
        if (f.line === 0) continue;
        const prev = worst.get(f.line);
        if (!prev || (rank[f.level] ?? 0) > (rank[prev] ?? 0)) worst.set(f.line, f.level);
      }
      const marked = new Map<number, string>();
      for (const m of fail.matchAll(/<span class="l( [ewn])?" id="F(\d+)"/g)) {
        if (m[1]) marked.set(Number(m[2]), m[1].trim());
      }
      expect({ id: x.id, marked }).toEqual({ id: x.id, marked: new Map([...worst].map(([l, lv]) => [l, cls[lv] ?? '?'])) });
    }
  });

  test('a finding without a location reads "file" and has no line link', () => {
    // Every "line N" link targets a line that exists in fails.cfg.
    for (const x of DATA.rules.filter((y) => y.examples)) {
      const fail = section(rulePage(x.id), 'fail');
      for (const m of fail.matchAll(/<a class="f-line" href="#F(\d+)">line (\d+)<\/a>/g)) {
        expect(m[1]).toBe(m[2]);
        expect(fail).toContain(`id="F${m[1]}"`);
      }
      expect(fail).not.toContain('href="#F0"');
      const zero = (x.examples?.fail.findings ?? []).filter((f) => f.line === 0).length;
      expect((fail.match(/<span class="f-line">file<\/span>/g) ?? []).length).toBe(zero);
    }
  });

  test('the caption names the version and says when the tool masks secrets', () => {
    const fail = decode(section(rulePage(r.id), 'fail'));
    expect(fail).toContain(`Exact output of ${ENGINE} for this rule on the config above, run with -v ${r.examples?.vendor}.`);
    // The caption names each example's own platform id (review Minor 3).
    for (const x of DATA.rules.filter((y) => y.examples)) {
      const caption = decode(section(rulePage(x.id), 'fail'));
      expect({ id: x.id, ok: caption.includes(`on the config above, run with -v ${x.examples?.vendor}.`), doubled: caption.includes(') (') }).toEqual({ id: x.id, ok: true, doubled: false });
    }
    for (const x of DATA.rules.filter((y) => y.examples)) {
      const masked = decode(section(rulePage(x.id), 'fail')).includes('The tool masks the secret (****) in every message.');
      expect({ id: x.id, masked }).toEqual({ id: x.id, masked: x.masksSecrets });
    }
  });

  test('a passing example shows the pass line', () => {
    const pass = decode(section(rulePage(r.id), 'pass'));
    expect(pass).toContain('passes.cfg');
    expect(pass).toContain('pass No findings from this rule.');
  });

  test('rule pages use only allow-listed elements, and engine text is escaped', () => {
    for (const x of DATA.rules) {
      // Attribute values are not markup (a `<` there is text), so they are blanked first.
      const html = rulePage(x.id)
        .replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>/g, '')
        .replace(/="[^"]*"/g, '=""');
      const names = new Set([...html.matchAll(/<([a-zA-Z][a-zA-Z0-9-]*)[\s>/]/g)].map((m) => (m[1] ?? '').toLowerCase()));
      const extra = [...names].filter((n) => !ALLOWED.has(n));
      expect({ id: x.id, extra }).toEqual({ id: x.id, extra: [] });
    }
    expect(rulePage('NET-SEC-004')).toContain('&lt;password&gt;');
  });

  test('message templates show a readable placeholder, never raw braces', () => {
    const tmpl = DATA.rules.filter((x) => x.messages.some((m) => /\{\w+\}/.test(m)));
    expect(tmpl.length).toBeGreaterThan(0);
    for (const x of tmpl) {
      const text = decode(rulePage(x.id).replace(/<script[\s\S]*?<\/script>/g, ''));
      expect({ id: x.id, braces: /\{\w+\}/.test(text) }).toEqual({ id: x.id, braces: false });
    }
    // The renderer itself: a placeholder becomes a marked label, never braces.
    expect(renderMessage('Bad line {nodeId} found')).toBe('Bad line <em class="ph">&lt;matching line&gt;</em> found');
    // Only an unfinished page lists what the rule reports (a finished page shows the example instead),
    // so check each one that does, even when there are none.
    const shown = tmpl.map((x) => section(rulePage(x.id), 'reports')).filter((r) => r !== '');
    for (const r of shown) expect(r).toContain('<em class="ph">');
  });

  test('prevalence: a rate only from minFilesForRate files, zero-file platforms hidden, the caveat beside every number', () => {
    let rates = 0;
    let commonChecked = 0;
    for (const x0 of DATA.rules) {
      const seen = section(rulePage(x0.id), 'seen');
      // A rule for every platform is shown only where it fired (review Minor 1).
      const common = DATA.vendors.every((v) => x0.vendors.includes(v.id)) && Object.keys(x0.prevalence).length > 0;
      const x = common ? { ...x0, vendors: x0.vendors.filter((v) => (x0.prevalence[v]?.filesFired ?? 0) > 0) } : x0;
      if (common) {
        commonChecked++;
        expect({ id: x.id, never: decode(seen).includes('did not fire on any public device config') }).toEqual({ id: x.id, never: x.vendors.length === 0 });
      }
      const meters = [...seen.matchAll(/<meter min="0" max="(\d+)" value="(\d+)"/g)].map((m) => ({ max: Number(m[1]), value: Number(m[2]) }));
      const want = x.vendors
        .map((v) => x.prevalence[v])
        .filter((p) => p !== undefined && p.applicableFiles >= MIN_FILES)
        .map((p) => ({ max: p?.applicableFiles ?? 0, value: p?.filesFired ?? 0 }));
      expect({ id: x.id, meters }).toEqual({ id: x.id, meters: want });
      rates += meters.length;
      expect({ id: x.id, caveat: decode(seen).includes(CAVEAT) }).toEqual({ id: x.id, caveat: true });
      // Platforms named in the section: those with applicable files (or none in the summary);
      // platforms with no applicable files only when no other platform is left.
      const named = [...seen.matchAll(/\sdata-v="([^"]+)"/g)].flatMap((m) => (m[1] ?? '').split(' '));
      const some = x.vendors.filter((v) => (x.prevalence[v]?.applicableFiles ?? 1) > 0);
      expect({ id: x.id, named: named.sort() }).toEqual({ id: x.id, named: (some.length > 0 ? some : x.vendors).sort() });
    }
    expect(rates).toBeGreaterThan(0);
    expect(commonChecked).toBeGreaterThan(0);
  });

  test('prevalence: a platform under minFilesForRate files shows "Not enough public" and no meter', () => {
    const small = DATA.rules.find((x) => {
      const ps = x.vendors.map((v) => x.prevalence[v]);
      return ps.every((p) => p === undefined || p.applicableFiles < MIN_FILES) && ps.some((p) => p !== undefined && p.applicableFiles > 0);
    });
    expect(small).toBeDefined();
    const seen = section(rulePage(small?.id ?? ''), 'seen');
    expect(decode(seen)).toContain('Not enough public');
    expect(seen).not.toContain('<meter');
  });

  test('NET-DOC-001 breadcrumb reads Rules / All platforms / NET-DOC-001, equal to the BreadcrumbList', () => {
    const html = rulePage('NET-DOC-001');
    const trail = between(html, /<nav class="crumbs" aria-label="Breadcrumb">/, '</nav>');
    const labels = [...trail.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? '').trim());
    expect(labels).toEqual(['Rules', 'All platforms', 'NET-DOC-001']);
    const lists = jsonLdBlocks(html)
      .map((b) => JSON.parse(b) as { '@type'?: string; itemListElement?: Array<{ name: string; item?: string }> })
      .filter((b) => b['@type'] === 'BreadcrumbList');
    expect(lists.length).toBe(1);
    expect(lists[0]?.itemListElement?.map((i) => i.name)).toEqual(labels);
    // The last crumb is the page itself; a middle crumb never points at the page.
    const items = lists[0]?.itemListElement ?? [];
    expect(items.at(-1)?.item).toBe(`${ORIGIN}/rules/NET-DOC-001/`);
    expect(items[1]?.item).toBe(VENDOR_PAGES ? `${ORIGIN}/vendors/` : undefined);
    expect(trail.includes('href="/vendors/"')).toBe(VENDOR_PAGES);
  });

  test('every rule page: visible crumbs equal the BreadcrumbList names; JSON-LD never holds a raw </script', () => {
    for (const x of DATA.rules) {
      const html = rulePage(x.id);
      const trail = between(html, /<nav class="crumbs" aria-label="Breadcrumb">/, '</nav>');
      const labels = [...trail.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? '').trim());
      const blocks = jsonLdBlocks(html);
      for (const b of blocks) {
        expect({ id: x.id, raw: /<\/script/i.test(b) || b.includes('<') }).toEqual({ id: x.id, raw: false });
      }
      const list = blocks
        .map((b) => JSON.parse(b) as { '@type'?: string; itemListElement?: Array<{ name: string }> })
        .find((b) => b['@type'] === 'BreadcrumbList');
      expect({ id: x.id, names: list?.itemListElement?.map((i) => i.name) }).toEqual({ id: x.id, names: labels });
      expect(labels[0]).toBe('Rules');
      expect(labels.at(-1)).toBe(x.id);
    }
  });

  test('a rule for one platform has that platform in its breadcrumb', () => {
    const one = DATA.rules.find((x) => x.vendors.length === 1 && x.vendors[0] === 'cisco-ios');
    const html = rulePage(one?.id ?? '');
    const trail = decode(between(html, /<nav class="crumbs" aria-label="Breadcrumb">/, '</nav>'));
    expect(trail).toContain('Cisco IOS / IOS-XE');
  });

  test('the suppression panel uses the platform comment leader and the rule id', () => {
    expect(decode(section(rulePage('NET-MGMT-001'), 'suppress'))).toContain('! sentriflow-disable-next-line NET-MGMT-001 -- ');
    const junos = DATA.rules.find((x) => x.vendors[0] === 'juniper-junos');
    expect(junos).toBeDefined();
    expect(decode(section(rulePage(junos?.id ?? ''), 'suppress'))).toContain(`# sentriflow-disable-next-line ${junos?.id ?? ''} -- `);
    expect(section(rulePage('NET-MGMT-001'), 'suppress')).toContain('href="https://docs.sentriflow.com.au/cli/suppressions/"');
  });

  test('actions: false-positive form with rule id and version, source at the commit or tag, edit link', () => {
    for (const x of [r, ruleData('NET-DOC-001')]) {
      const html = decode(rulePage(x.id));
      const hrefs = [...rulePage(x.id).matchAll(/\shref="([^"]+)"/g)].map((m) => decode(m[1] ?? ''));
      expect(hrefs).toContain(
        `https://github.com/sentriflow/sentriflow/issues/new?template=false_result.yml&rule_id=${x.id}&version=${DATA.build.version}`,
      );
      expect(hrefs).toContain(
        `https://github.com/sentriflow/sentriflow/blob/${DATA.build.tag ?? DATA.build.commit}/${x.source.path}#L${x.source.line}`,
      );
      expect(hrefs).toContain(`https://github.com/sentriflow/sentriflow/edit/main/packages/rules-default/content/rules/${x.id}.yaml`);
      // Ruling C5a: only a rule with an example has something to open in the playground.
      expect(hrefs.some((h) => h.startsWith('/play/?'))).toBe(PLAYGROUND && x.examples !== undefined);
      expect(html).toContain('SentriFlow checks configuration settings. It does not assess or certify compliance with any standard.');
    }
  });

  test('facts: severity levels default first, platforms with tier, CWE links to MITRE, Added in', () => {
    const sec = ruleData('CISCO-SEC-001');
    const facts = between(rulePage(sec.id), /<dl class="facts"[^>]*>/, '</dl>');
    const levels = [...facts.matchAll(/<span class="sev sev-(error|warning|info)">/g)].map((m) => m[1]);
    expect(levels).toEqual(sec.levels);
    expect(decode(facts)).toContain('Tier 1');
    for (const c of sec.cwe) {
      expect(facts).toContain(`href="https://cwe.mitre.org/data/definitions/${c.replace('CWE-', '')}.html"`);
    }
    if (sec.since) expect(decode(facts)).toContain(sec.since);
  });

  test('related rules: "The same check on other platforms" lists exactly sameCheck', () => {
    const withSame = DATA.rules.filter((x) => x.sameCheck.length > 0);
    expect(withSame.length).toBeGreaterThan(0);
    for (const x of withSame) {
      const rel = section(rulePage(x.id), 'related');
      const list = between(rel, /<h3[^>]*>The same check on other platforms<\/h3>\s*<ul class="rel">/, '</ul>');
      const ids = [...list.matchAll(/<a[^>]*href="\/rules\/([^/"]+)\/"/g)].map((m) => m[1]);
      expect({ id: x.id, ids }).toEqual({ id: x.id, ids: x.sameCheck });
    }
  });

  test('titles end "| SentriFlow" and descriptions are 110 to 155 characters (rulings C2, C3)', () => {
    for (const x of DATA.rules) {
      const html = rulePage(x.id);
      const title = decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
      const description = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
      expect({ id: x.id, ok: title.startsWith(`${x.id}: `) && title.endsWith(' | SentriFlow') }).toEqual({ id: x.id, ok: true });
      expect({ id: x.id, description, ok: description.length >= 110 && description.length <= 155 }).toEqual({
        id: x.id,
        description,
        ok: true,
      });
    }
    const title = decode(rulePage(r.id).match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
    expect(title).toBe(`${r.id}: ${r.title ?? ''} (Cisco IOS) | SentriFlow`);
  });

  test('home-page findings link each rule id to its rule page', () => {
    const html = read('index.html');
    const links = [...html.matchAll(/<a class="f-rule" href="([^"]+)" target="_blank">([^<]+)<span/g)];
    expect(links.length).toBeGreaterThan(0);
    for (const m of links) expect(m[1]).toBe(`/rules/${m[2]}/`);
  });
});

// ---------- Unfinished and removed rule pages (Task 10) ----------

const REMOVED = DATA.removed;
const CONTRIB = 'https://github.com/sentriflow/sentriflow/blob/main/CONTRIBUTING.md#finishing-a-rule-page';

function hrefsOf(html: string): string[] {
  return [...html.matchAll(/\shref="([^"]+)"/g)].map((m) => decode(m[1] ?? ''));
}

/** The checklist items of an unfinished page: key to done. */
function checklist(html: string): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const m of html.matchAll(/<li[^>]*data-item="([^"]+)"[^>]*data-done="(true|false)"/g)) out[m[1] ?? ''] = m[2] === 'true';
  return out;
}

describe('known issues (review I7)', () => {
  const known = DATA.rules.filter((r) => r.knownIssue !== undefined);
  const catalogue = read('rules/index.html');

  test('the data marks the rules that carry a known issue, and they keep their pages and rows', () => {
    expect(known.map((r) => r.id).sort()).toEqual([
      'CUM-CMD-001', 'CUM-CMD-002', 'HUAWEI-CTRL-001', 'HUAWEI-IF-006', 'HUAWEI-IF-007', 'HUAWEI-SYS-001',
      'HUAWEI-VTY-002', 'JUN-MGMT-008', 'MIK-BGP-001', 'MIK-FW-001', 'MIK-FW-007', 'MIK-HA-001', 'MIK-SEC-004',
    ]);
    for (const r of known) expect(existsSync(join(DIST, pageFile(`/rules/${r.id}/`)))).toBe(true);
  });

  test('a rule page shows its known issue as a warning callout above the first section', () => {
    for (const r of DATA.rules) {
      const html = rulePage(r.id);
      const at = html.indexOf('<div class="callout callout-warning"');
      if (r.knownIssue === undefined) {
        expect({ id: r.id, callout: at }).toEqual({ id: r.id, callout: -1 });
        continue;
      }
      expect({ id: r.id, callout: at > 0 }).toEqual({ id: r.id, callout: true });
      expect(at).toBeLessThan(html.indexOf('<h2'));
      const box = html.slice(at, html.indexOf('</div></div>', at));
      expect(decode(box)).toContain('Known issue');
      expect(decode(box)).toContain(r.knownIssue);
    }
  });

  test('the catalogue row carries a "(known issue)" tag that links to the rule page', () => {
    const tags = [...catalogue.matchAll(/<a class="needs" href="([^"]+)">\(known issue\)<\/a>/g)].map((m) => m[1]);
    expect(tags.sort()).toEqual(known.map((r) => `/rules/${r.id}/`).sort());
  });
});

describe('unfinished rule pages ("adopt this rule")', () => {
  test('every removed id has a page, and no id is both active and removed', () => {
    expect(REMOVED.length).toBeGreaterThan(0);
    const active = new Set(DATA.rules.map((x) => x.id));
    for (const x of REMOVED) {
      expect({ id: x.id, page: existsSync(join(DIST, 'rules', x.id, 'index.html')) }).toEqual({ id: x.id, page: true });
      expect(active.has(x.id)).toBe(false);
    }
  });

  test('noindex, follow; "How to fix it" is the first H2; no "Why it matters" without why', () => {
    for (const x of DATA.rules.filter((y) => !y.indexable)) {
      const heads = h2s(rulePage(x.id));
      expect({ id: x.id, first: heads[0] }).toEqual({ id: x.id, first: 'How to fix it' });
      if (!x.why) expect(heads).not.toContain('Why it matters');
      if (!x.examples) expect(heads).not.toContain('A config that fails');
    }
  });

  test('the checklist ticks exactly what completeness says is there', () => {
    for (const x of DATA.rules.filter((y) => !y.indexable)) {
      const html = rulePage(x.id);
      expect({ id: x.id, list: checklist(html) }).toEqual({
        id: x.id,
        list: { title: x.completeness.title, why: x.completeness.why, examples: x.completeness.examples },
      });
    }
  });

  test('the box offers the contribution links and the primary action; indexable pages have none of it', () => {
    for (const x of DATA.rules.filter((y) => !y.indexable)) {
      const html = rulePage(x.id);
      const text = decode(html);
      const hrefs = hrefsOf(html);
      expect(text).toContain('This page is not finished');
      expect(text).toContain('Adding them is a good first contribution: you need to know the platform, not the engine.');
      expect(text).toContain('How to add an example');
      expect(text).toContain('Edit on GitHub');
      expect(text).toContain('Add what is missing');
      expect(hrefs).toContain(CONTRIB);
      expect(hrefs).toContain(`https://github.com/sentriflow/sentriflow/edit/main/packages/rules-default/content/rules/${x.id}.yaml`);
    }
    expect(decode(rulePage(r.id))).not.toContain('This page is not finished');
  });

  test('"What it reports" lists the messages and is left out when there are none', () => {
    for (const x of DATA.rules.filter((y) => !y.indexable)) {
      const heads = h2s(rulePage(x.id));
      expect({ id: x.id, has: heads.includes('What it reports') }).toEqual({ id: x.id, has: x.messages.length > 0 });
    }
  });
});

describe('removed rule pages', () => {
  const page = (id: string): string => rulePage(id);

  test('ARI-MLAG-002: removal sentence, replacement link, noindex, no false-positive form', () => {
    const html = page('ARI-MLAG-002');
    const text = decode(html);
    expect(text).toContain('This rule was removed in SentriFlow 0.7.0.');
    expect(hrefsOf(html)).toContain('/rules/NET-DOC-001/');
    expect(text).toContain('Use NET-DOC-001');
    expect(html).not.toContain('false_result.yml');
    expect(html).toContain('<meta name="robots" content="noindex, follow">');
    expect(text).toContain('If your version of the tool still prints ARI-MLAG-002, it is older than 0.7.0: update.');
    const h1 = decode(html.match(/<h1[\s>][\s\S]*?<\/h1>/)?.[0] ?? '');
    expect(h1).toContain('ARI-MLAG-002');
    expect(h1).toContain('(removed)');
    expect(h1).toContain('Port-Channel with MLAG should have description');
  });

  test('a commit hash in a removal reason links to the commit (review Minor 8)', () => {
    const html = page('JSON-COMMON-002');
    expect(html).toContain('<a class="ext mono" href="https://github.com/sentriflow/sentriflow/commit/e65e3a7">e65e3a7</a>');
  });

  test('every removed page: noindex, no playground, corpus or false-positive form, a real replacement target, one H1', () => {
    for (const x of REMOVED) {
      const html = page(x.id);
      const hrefs = hrefsOf(html);
      expect({ id: x.id, noindex: html.includes('<meta name="robots" content="noindex, follow">') }).toEqual({ id: x.id, noindex: true });
      // The header and footer link /play/ on every page; the playground button is the /play/? link.
      expect(hrefs.some((h) => h.startsWith('/play/?'))).toBe(false);
      expect(html).not.toContain('false_result.yml');
      expect(html).not.toContain('id="seen"');
      expect(decode(html)).not.toContain('Report a false positive');
      expect((html.match(/<h1[\s>]/g) ?? []).length).toBe(1);
      expect(decode(html)).toContain(`This rule was removed in SentriFlow ${x.removedIn}.`);
      const use = hrefs.filter((h) => h.startsWith('/rules/') && h !== `/rules/${x.id}/` && h !== '/rules/');
      if (x.replacedBy) {
        expect(hrefs).toContain(`/rules/${x.replacedBy}/`);
        expect(existsSync(join(DIST, 'rules', x.replacedBy, 'index.html'))).toBe(true);
      }
      for (const h of use) expect({ id: x.id, h, ok: existsSync(join(DIST, h.slice(1), 'index.html')) }).toEqual({ id: x.id, h, ok: true });
    }
  });

  test('breadcrumbs: All platforms for common, else the platform; the middle crumb is not linked until vendor pages exist', () => {
    for (const x of REMOVED) {
      const html = page(x.id);
      const nav = between(html, /<nav class="crumbs"[^>]*>/, '</nav>');
      const labels = [...nav.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? '').trim());
      const mid = x.vendor === 'common' ? 'All platforms' : (DATA.vendors.find((v) => v.id === x.vendor)?.shortName ?? '');
      expect({ id: x.id, labels }).toEqual({ id: x.id, labels: ['Rules', mid, x.id] });
      expect(nav.includes('href="/vendors/')).toBe(VENDOR_PAGES);
    }
    expect(REMOVED.some((x) => x.vendor === 'common')).toBe(true);
  });

  test('titles end "| SentriFlow" and descriptions are 110 to 155 characters', () => {
    for (const x of REMOVED) {
      const html = page(x.id);
      const title = decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
      const description = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
      expect({ id: x.id, ok: title.startsWith(`${x.id} (removed)`) && title.endsWith(' | SentriFlow') }).toEqual({ id: x.id, ok: true });
      expect({ id: x.id, ok: description.length >= 110 && description.length <= 155 }).toEqual({ id: x.id, ok: true });
    }
  });

  test('engine text on removed pages is escaped, and only allow-listed elements appear', () => {
    for (const x of REMOVED) {
      const names = new Set([...page(x.id).matchAll(/<([a-z][a-z0-9]*)[\s>/]/g)].map((m) => m[1] ?? ''));
      for (const n of names) expect({ id: x.id, n, ok: ALLOWED.has(n) }).toEqual({ id: x.id, n, ok: true });
    }
  });
});

// Spec Part B: ids only a prerelease has. In checkout mode the list is empty and
// the page checks below pass vacuously (ruling C10); test/prerelease-build.test.ts
// runs the same checks on a fixture build with a non-empty list.
describe('prerelease placeholder pages', () => {
  test('every prerelease id has a noindex placeholder page with its notice and source link, listed nowhere', () => {
    expect(prereleaseProblems(DIST, DATA.prerelease)).toEqual([]);
  });

  test('no id is in two of rules, removed and prerelease', () => {
    const seen = new Map<string, string>();
    const twice: string[] = [];
    for (const [list, ids] of [['rules', DATA.rules], ['removed', DATA.removed], ['prerelease', DATA.prerelease]] as const) {
      for (const { id } of ids) {
        const first = seen.get(id);
        if (first !== undefined) twice.push(`${id}: ${first} and ${list}`);
        else seen.set(id, list);
      }
    }
    expect(twice).toEqual([]);
  });

  test('the 404 page says a prerelease link gets its page with the next release', () => {
    expect(decode(read('404.html'))).toContain(PRERELEASE_404);
  });
});

describe('example vendor (carried from Task 9)', () => {
  test('the fails.cfg, passes.cfg and suppression panels name the example\'s own platform', () => {
    const withEx = DATA.rules.filter((x) => x.examples);
    expect(withEx.length).toBeGreaterThan(0);
    for (const x of withEx) {
      const want = DATA.vendors.find((v) => v.id === x.examples?.vendor)?.name ?? '?';
      const metas = [...rulePage(x.id).matchAll(/<span class="file-meta">([^<]*)<\/span>/g)].map((m) => decode(m[1] ?? ''));
      expect({ id: x.id, metas }).toEqual({ id: x.id, metas: [want, want, want] });
    }
    const doc = ruleData('NET-DOC-001');
    const name = DATA.vendors.find((v) => v.id === doc.examples?.vendor)?.name;
    expect(decode(section(rulePage('NET-DOC-001'), 'fail'))).toContain(name ?? '?');
  });

  test('the suppression comment uses the example vendor leader', () => {
    for (const x of DATA.rules.filter((y) => y.examples)) {
      const leader = DATA.vendors.find((v) => v.id === x.examples?.vendor)?.commentLeader ?? '?';
      expect(decode(section(rulePage(x.id), 'suppress'))).toContain(`${leader} sentriflow-disable-next-line ${x.id} -- `);
    }
  });
});

describe('community page, "Finish a rule page"', () => {
  test('has the adopt section with the CONTRIBUTING link', () => {
    const html = read('community/index.html');
    expect(html).toContain('id="adopt"');
    expect(decode(html)).toContain('Finish a rule page');
    expect(hrefsOf(html).includes(CONTRIB)).toBe(DATA.rules.some((rule) => !rule.indexable));
  });
});

describe('rule catalogue', () => {
  const html = read('rules/index.html');
  const css = read('rules/filters.css');
  const json = JSON.parse(read('rules/rules.json')) as { version: string; build?: string; commit?: string; generated: string; rules: Array<Record<string, unknown>> };
  const rows = [...html.matchAll(/<tr\b([^>]*\bdata-v="[^"]*"[^>]*)>/g)].map((m) => m[1] ?? '');
  const categories = [...new Set(DATA.rules.map((r) => r.category))];

  test('has one row per active rule, in vendor order then id', () => {
    expect(rows.length).toBe(DATA.rules.length);
    const ids = [...html.matchAll(/<th scope="row"><a class="mono" href="\/rules\/([^/"]+)\/">/g)].map((m) => m[1] ?? '');
    const order = new Map(DATA.vendors.map((v, i) => [v.id, i]));
    const want = [...DATA.rules]
      .sort((a, b) => (order.get(a.vendors[0] ?? '') ?? 99) - (order.get(b.vendors[0] ?? '') ?? 99) || (a.id < b.id ? -1 : 1))
      .map((r) => r.id);
    expect(ids).toEqual(want);
  });

  test('rows carry data-v, data-s and data-c', () => {
    const ids = [...html.matchAll(/<tr\b[^>]*\bdata-v="([^"]*)"[^>]*>\s*<th scope="row"><a class="mono" href="\/rules\/([^/"]+)\//g)];
    const docRow = ids.find((m) => m[2] === 'NET-DOC-001');
    expect((docRow?.[1] ?? '').split(' ')).toEqual(DATA.vendors.map((v) => v.id));
    for (const r of rows) {
      expect(r).toMatch(/data-s="(error|warning|info)"/);
      expect(r).toMatch(/data-c="[a-z0-9-]+"/);
    }
  });

  test('filters.css has one rule per platform, category and severity, and is linked from /rules/ only', () => {
    const rules = css.split('\n').filter((l) => l.startsWith('.cat:has('));
    expect(rules.length).toBe(DATA.vendors.length + categories.length + 3);
    for (const v of DATA.vendors) expect(css).toContain(`#f-platform option[value="${v.id}"]:checked) tr[data-v]:not([data-v~="${v.id}"]) { display: none; }`);
    for (const c of categories) expect(css).toContain(`#f-cat option[value="${categorySlug(c)}"]:checked) tr[data-c]:not([data-c="${categorySlug(c)}"]) { display: none; }`);
    for (const s of ['error', 'warning', 'info']) expect(css).toContain(`#f-sev-${s}:not(:checked)) tr[data-s="${s}"] { display: none; }`);
    expect(css).toContain('@supports not selector(:has(*))');
    expect(css).toContain('counter-increment');
    expect(css).not.toContain('<');
    const linking = htmlFiles().filter((f) => readFileSync(f, 'utf8').includes('/rules/filters.css')).map((f) => relative(DIST, f));
    expect(linking).toEqual([join('rules', 'index.html')]);
    expect(html).toContain('<link rel="stylesheet" href="/rules/filters.css">');
    expect(css).toContain('@media (max-width: 39.99rem)');
    expect(css).toContain('.rule-table.filterable');
  });

  test('the filter controls exist, with severity counts', () => {
    expect(html).toContain('id="f-platform"');
    expect(html).toContain('id="f-cat"');
    for (const s of ['error', 'warning', 'info']) {
      const n = DATA.rules.filter((r) => r.level === s).length;
      expect(html).toMatch(new RegExp(`id="f-sev-${s}"[^>]*checked`));
      expect(decode(html)).toContain(`(${n})`);
    }
    expect(html).toMatch(/<div class="cat"/);
    expect(html).not.toContain('<input type="search"');
  });

  test('has the lede, title, description, JSON link and no script but copy.js', () => {
    expect(decode(html)).toContain(`${DATA.rules.length} rules for ${DATA.vendors.length} platforms, as shipped in ${ENGINE}. Each has its own page.`);
    expect(html).toContain('<title>All rules | SentriFlow</title>');
    const d = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    expect(d.length).toBeGreaterThanOrEqual(110);
    expect(d.length).toBeLessThanOrEqual(155);
    expect(d).toContain(String(DATA.rules.length));
    expect(d).toBe(catalogueDescription(DATA.build, DATA.rules.length, DATA.vendors.length));
    expect(hrefsOf(html)).toContain('/rules/rules.json');
    const srcs = [...html.matchAll(/<script\b[^>]*\ssrc="([^"]+)"/g)].map((m) => m[1]);
    expect(srcs).toEqual(['/copy.js']);
    // One wording for any count, so the CSS counter never prints "1 rules shown" (review Minor 8).
    expect(decode(html)).toContain(`Rules shown: ${DATA.rules.length}`);
    expect(css).toContain('content: "Rules shown: " counter(shown);');
    expect(css).not.toContain('rules shown');
  });

  test('jump links to /vendors/<id>/#rules resolve to built pages with that anchor', () => {
    expect(VENDOR_PAGES).toBe(true);
    // The header and footer also link /vendors/; the jump links are the ones with an anchor.
    const hrefs = hrefsOf(html).filter((h) => h.startsWith('/vendors/') && h.includes('#'));
    expect(hrefs).toEqual(DATA.vendors.map((v) => `/vendors/${v.id}/#rules`));
    for (const h of hrefs) expect({ h, ok: vendorLinkResolves(h) }).toEqual({ h, ok: true });
    expect(decode(html)).toContain('Jump to a platform');
  });

  test('incomplete rules carry a tag that links to /community/#adopt', () => {
    expectCoverageLinks(html, DATA.rules);
  });

  test('lists the removed rules with links to their pages', () => {
    expect(decode(html)).toContain('Removed rules');
    for (const x of DATA.removed) expect(hrefsOf(html)).toContain(`/rules/${x.id}/`);
  });

  test('rules.json has the public fields only', () => {
    expect(json.version).toBe(DATA.build.version);
    // A build without a release tag says so (review I1).
    if (DATA.build.tag === undefined) {
      expect(json.build).toBe('development');
      expect(json.commit).toBe(DATA.build.commit);
    } else {
      expect(json.build).toBeUndefined();
    }
    expect(json.rules.length).toBe(DATA.rules.length);
    const fields = ['id', 'title', 'vendors', 'level', 'levels', 'category', 'cwe', 'remediation', 'description', 'url', 'indexable'];
    for (const r of json.rules) {
      expect(Object.keys(r).every((k) => fields.includes(k))).toBe(true);
      for (const banned of ['examples', 'checks', 'why', 'messages', 'sources']) expect(r).not.toHaveProperty(banned);
      expect(String(r.url)).toBe(`${ORIGIN}/rules/${String(r.id)}/`);
    }
  });
});

/** True when an internal /vendors/ link points at a built page that has the fragment's id. */
function vendorLinkResolves(href: string): boolean {
  const [path = '', frag] = href.split('#');
  const file = join(DIST, pageFile(path));
  if (!existsSync(file)) return false;
  return frag === undefined || readFileSync(file, 'utf8').includes(`id="${frag}"`);
}

describe('vendor pages', () => {
  const vendorPage = (id: string): string => read(`vendors/${id}/index.html`);
  const MIN = DATA.corpus.minFilesForRate;
  const CAVEAT = 'These are public lab and example configurations, not production networks.';
  const cisco = DATA.vendors.find((v) => v.id === 'cisco-ios');
  const small = DATA.vendors.find((v) => v.tier === 'experimental' && v.corpus !== undefined && v.corpus.deviceFiles < MIN);
  const big = DATA.vendors.find((v) => v.tier === 'experimental' && (v.corpus?.deviceFiles ?? 0) >= MIN);
  const none = DATA.vendors.find((v) => v.corpus === undefined);
  const pct = (n: number): string => `${n}%`;

  test('all platforms have a page, and the fixtures for the tests exist', () => {
    expect(DATA.vendors.length).toBe(16);
    for (const v of DATA.vendors) expect({ id: v.id, ok: existsSync(join(DIST, 'vendors', v.id, 'index.html')) }).toEqual({ id: v.id, ok: true });
    expect(cisco && small && big && none).toBeTruthy();
  });

  test('VENDOR_PAGES is on', () => {
    expect(VENDOR_PAGES).toBe(true);
  });

  test('cisco-ios: header line and the four stat values equal the summary', () => {
    const html = vendorPage('cisco-ios');
    const c = cisco?.corpus;
    expect(c).toBeDefined();
    const text = decode(html);
    expect(text).toContain(`${cisco?.ruleCount} rules · tested on ${c?.deviceFiles} public device configs from ${c?.sources} sources`);
    const stats = section(html, 'support');
    const dds = [...stats.matchAll(/<dd>([\s\S]*?)<\/dd>/g)].map((m) => decode(m[1] ?? '').trim());
    expect(dds).toEqual([String(c?.deviceFiles), String(c?.sources), pct(c?.detectedPct ?? -1), pct(c?.parseCleanPct ?? -1)]);
    expect(html).toContain('<dl class="statrow">');
  });

  test('stat percentages equal the summary at or above the threshold; below it there is no % stat and the sentence instead', () => {
    for (const v of DATA.vendors.filter((x) => x.corpus)) {
      const sec = section(vendorPage(v.id), 'support');
      const dds = [...sec.matchAll(/<dd>([\s\S]*?)<\/dd>/g)].map((m) => decode(m[1] ?? '').trim());
      const enough = (v.corpus?.deviceFiles ?? 0) >= MIN;
      const counts = [String(v.corpus?.deviceFiles), String(v.corpus?.sources)];
      if (enough) {
        expect({ id: v.id, dds }).toEqual({ id: v.id, dds: [...counts, pct(v.corpus?.detectedPct ?? -1), pct(v.corpus?.parseCleanPct ?? -1)] });
        expect(decode(sec)).not.toContain('to give a rate');
      } else {
        expect({ id: v.id, dds }).toEqual({ id: v.id, dds: counts });
        expect(sec).not.toContain('%');
        expect(decode(sec)).toContain(`Not enough public ${v.name} configs to give a rate.`);
      }
    }
    expect(DATA.vendors.some((v) => v.corpus && v.corpus.deviceFiles < MIN)).toBe(true);
  });

  test('"What it checks" lists exactly the rules whose vendors include the platform, grouped under H3s', () => {
    for (const v of DATA.vendors) {
      const html = vendorPage(v.id);
      const body = between(html, /<section[^>]*aria-labelledby="rules"[^>]*>/, '</section>');
      const ids = [...body.matchAll(/<th scope="row"><a class="mono" href="\/rules\/([^/"]+)\/">/g)].map((m) => m[1] ?? '');
      const want = DATA.rules.filter((r) => r.vendors.includes(v.id)).map((r) => r.id).sort();
      expect({ id: v.id, ids: [...ids].sort() }).toEqual({ id: v.id, ids: want });
      expect(want.length).toBe(v.ruleCount);
      expect(new Set(ids).size).toBe(ids.length);
      const h3s = [...body.matchAll(/<h3[^>]*>([\s\S]*?)<\/h3>/g)].map((m) => decode(m[1] ?? ''));
      const cats = new Set(DATA.rules.filter((r) => r.vendors.includes(v.id)).map((r) => r.category));
      expect(h3s.length).toBe(cats.size);
      expect(html).toContain('id="rules"');
    }
  });

  test('H2 order, tier paragraphs and caveat, guides and topics when present', () => {
    for (const v of DATA.vendors) {
      const html = vendorPage(v.id);
      const text = decode(html);
      const main = between(html, /<div class="wrap page vendor">/, '<footer');
      const heads = [...main.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => decode(m[1] ?? '').trim());
      const shows = (v.corpus?.deviceFiles ?? 0) >= MIN;
      const hasTopic = DATA.rules.some((r) => r.topic && TOPICS.includes(r.topic) && r.vendors.includes(v.id));
      const want = ['Support status', 'Check a config', 'What it checks', ...(shows ? ['Most common findings on public configs'] : []), ...(v.knownGaps.length > 0 ? ['Known gaps'] : []), ...(v.guides.length > 0 || hasTopic ? ['Guides and related'] : [])];
      expect({ id: v.id, heads }).toEqual({ id: v.id, heads: want });
      if (v.tier === 'tier1') {
        expect(text).toContain('Tier 1 means: at least 20 configs from at least 2 sources, 99% parse clean, 95% detected. The bar covers parsing and detection, not the accuracy of every rule.');
        expect(text).not.toContain('Experimental means');
      } else {
        expect(text).toContain('Experimental means the same engine and rules, but too few public configs to meet the Tier 1 bar. Expect parser gaps and false positives, and pass --vendor if auto-detection gets it wrong.');
      }
      if (v.corpus) expect(text).toContain(CAVEAT);
    }
  });

  test('every Experimental vendor keeps the site design paragraph and says, from its numbers, why it is Experimental (review I8)', () => {
    for (const v of DATA.vendors.filter((x) => x.tier === 'experimental')) {
      const text = decode(section(vendorPage(v.id), 'support'));
      expect(text).toContain(EXPERIMENTAL_MEANS.replace(/`/g, ''));
      expect({ id: v.id, reason: text.includes(experimentalReason(v, MIN)) }).toEqual({ id: v.id, reason: true });
    }
    expect(decode(vendorPage('nokia-sros'))).toContain('parsed without a parser warning (the bar is 99%)');
  });

  test('the Experimental vendor with few device files has no "Most common findings" and has the donation callout', () => {
    const html = vendorPage(small?.id ?? '');
    expect(decode(html)).not.toContain('Most common findings');
    expect(decode(html)).toContain('Have a public or sanitised config for this platform?');
    expect(hrefsOf(html)).toContain('/community/');
    expect(decode(html)).toContain(`${small?.corpus?.deviceFiles} public device config`);
    expect(decode(vendorPage('cisco-ios'))).not.toContain('Have a public or sanitised config');
    expect(html).toContain('tag-exp');
  });

  test('cisco-ios: most common findings are the top 5 by filesFired, beside the caveat', () => {
    const html = vendorPage('cisco-ios');
    const sec = between(html, /<section[^>]*aria-labelledby="common"[^>]*>/, '</section>');
    const ids = [...sec.matchAll(/<th scope="row"><a class="mono" href="\/rules\/([^/"]+)\/">/g)].map((m) => m[1] ?? '');
    const ranked = DATA.rules
      .filter((r) => (r.prevalence['cisco-ios']?.filesFired ?? 0) > 0)
      .sort((a, b) => (b.prevalence['cisco-ios']?.filesFired ?? 0) - (a.prevalence['cisco-ios']?.filesFired ?? 0) || (a.id < b.id ? -1 : 1))
      .slice(0, 5)
      .map((r) => r.id);
    expect(ids).toEqual(ranked);
    expect(ids.length).toBeGreaterThan(0);
    expect(decode(sec)).toContain(CAVEAT);
    const first = DATA.rules.find((r) => r.id === ids[0])?.prevalence['cisco-ios'];
    expect(decode(sec)).toContain(`${first?.filesFired} of ${first?.applicableFiles}`);
  });

  test('every most-common-findings row has at least the threshold applicable files', () => {
    for (const v of DATA.vendors) {
      const sec = between(vendorPage(v.id), /<section[^>]*aria-labelledby="common"[^>]*>/, '</section>');
      for (const m of sec.matchAll(/<td>(\d+) of (\d+)<\/td>/g)) expect({ id: v.id, ok: Number(m[2]) >= MIN }).toEqual({ id: v.id, ok: true });
    }
  });

  test('a vendor at the threshold shows the section; the threshold comes from the data', () => {
    expect(big).toBeDefined();
    expect(decode(vendorPage(big?.id ?? ''))).toContain('Most common findings on public configs');
    for (const v of DATA.vendors) {
      const has = decode(vendorPage(v.id)).includes('Most common findings on public configs');
      expect({ id: v.id, has }).toEqual({ id: v.id, has: (v.corpus?.deviceFiles ?? 0) >= MIN });
    }
  });

  test('a platform without corpus files shows no corpus numbers', () => {
    const html = vendorPage(none?.id ?? '');
    const text = decode(html);
    expect(text).not.toMatch(/tested on \d/);
    expect(html).not.toContain('<dl class="statrow">');
    expect(text).toContain('No public device configs');
  });

  test('check a config: export commands and the sentriflow command; the playground button exactly while PLAYGROUND is on', () => {
    for (const v of DATA.vendors) {
      const html = vendorPage(v.id);
      const sec = decode(between(html, /<section[^>]*aria-labelledby="check"[^>]*>/, '</section>'));
      for (const c of v.exportCommands) expect(sec).toContain(c);
      expect(sec).toContain(`sentriflow -f human -v ${v.id} router.cfg`);
      expect(/href="\/play\/\?(?:vendor|sample)=/.test(html)).toBe(PLAYGROUND);
    }
  });

  test('known gaps render inline code, and every gap appears', () => {
    const v = DATA.vendors.find((x) => x.knownGaps.some((g) => g.includes('`')));
    expect(v).toBeDefined();
    const sec = between(vendorPage(v?.id ?? ''), /<section[^>]*aria-labelledby="gaps"[^>]*>/, '</section>');
    expect(sec).toContain('<code>');
    expect(decode(sec)).not.toContain('`');
    for (const g of v?.knownGaps ?? []) expect(decode(sec)).toContain(g.replace(/`/g, ''));
  });

  test('the Cisco platform page links the staged guide under the same path', () => {
    const html = vendorPage('cisco-ios');
    expect(hrefsOf(html)).toContain(new URL(cisco?.guides[0]?.url ?? '').pathname);
  });

  test('breadcrumb, canonical, title, description and indexability', () => {
    for (const v of DATA.vendors) {
      const html = vendorPage(v.id);
      const trail = between(html, /<nav class="crumbs" aria-label="Breadcrumb">/, '</nav>');
      const labels = [...trail.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1] ?? '').trim());
      expect(labels).toEqual(['Vendors', v.name]);
      expect(trail).toContain('href="/vendors/"');
      const title = decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
      expect(title).toBe(`${v.name} config linter: ${v.ruleCount} rules, ${v.tier === 'tier1' ? 'Tier 1' : 'Experimental'} | SentriFlow`);
      const d = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
      expect({ id: v.id, ok: d.length >= 110 && d.length <= 155 }).toEqual({ id: v.id, ok: true });
      expect(html).toContain(`<link rel="canonical" href="${ORIGIN}/vendors/${v.id}/">`);
      expect(html).not.toContain('name="robots"');
      expect((html.match(/<h1[\s>]/g) ?? []).length).toBe(1);
      expect(decode(between(html, /<h1[^>]*>/, '</h1>')).trim()).toBe(v.name);
    }
  });

  test('banned wording stays out of the vendor pages', () => {
    for (const v of DATA.vendors) {
      // Engine rule text is not site prose (ruling C6): `$9$` is a legitimate Junos secret format.
      const html = vendorPage(v.id);
      const text = decode(html.replace(between(html, /<section[^>]*aria-labelledby="rules"[^>]*>/, '</section>'), ''));
      expect(text).not.toMatch(/\b(best|cvss)\b/i);
      expect(text).not.toMatch(/[$€£]\s?\d/);
    }
  });

  test('index: 16 rows, Tier 1 first, and the numbers equal the summary', () => {
    const html = read('vendors/index.html');
    const body = between(html, /<tbody>/, '</tbody>');
    const rows = [...body.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].map((m) => m[1] ?? '');
    expect(rows.length).toBe(16);
    expect(decode(between(html, /<h1[^>]*>/, '</h1>')).trim()).toBe('Supported platforms');
    const hrefs = rows.map((r) => r.match(/href="([^"]+)"/)?.[1]);
    expect(hrefs).toEqual(DATA.vendors.map((v) => `/vendors/${v.id}/`));
    const tiers = DATA.vendors.map((v) => v.tier);
    expect(tiers).toEqual([...tiers].sort((a, b) => (a === b ? 0 : a === 'tier1' ? -1 : 1)));
    rows.forEach((r, i) => {
      const v = DATA.vendors[i];
      const cells = [...r.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/g)].map((m) => decode(m[1] ?? '').trim());
      expect(cells[0]).toBe(v?.name ?? '?');
      expect(cells[1]).toBe(v?.tier === 'tier1' ? 'Tier 1' : 'Experimental');
      expect(cells[2]).toBe(v?.corpus ? String(v.corpus.deviceFiles) : '0');
      const rate = v?.corpus !== undefined && v.corpus.deviceFiles >= DATA.corpus.minFilesForRate;
      expect(cells[3]).toBe(rate && v?.corpus ? pct(v.corpus.detectedPct) : 'n/a');
      expect(cells[4]).toBe(rate && v?.corpus ? pct(v.corpus.parseCleanPct) : 'n/a');
      expect(cells[5]).toBe(String(v?.ruleCount));
    });
    const text = decode(html);
    expect(text).toContain('What the labels mean');
    expect(text).toContain('Not supported yet');
    expect(text).toContain(`n/a: not enough public configs to give a rate (fewer than ${DATA.corpus.minFilesForRate}).`);
    expect(text).toContain(`${DATA.corpus.deviceFiles} public device configs from ${DATA.corpus.sources} sources. ${CAVEAT}`);
    expect(text).toContain('Cisco ASA and IOS-XR');
    expect(text).toContain(CAVEAT);
    expect(html).toContain(`<link rel="canonical" href="${ORIGIN}/vendors/">`);
    const d = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    expect(d.length).toBeGreaterThanOrEqual(110);
    expect(d.length).toBeLessThanOrEqual(155);
    expect(decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '')).toMatch(/ \| SentriFlow$/);
  });

  test('sitemap lastmod of vendor pages, the index and the catalogue is the release date', () => {
    const index = read('sitemap-index.xml');
    const entries: Array<{ loc: string; lastmod: string | undefined }> = [];
    for (const m of index.matchAll(/<loc>([^<]+)<\/loc>/g)) {
      const sub = read((m[1] ?? '').slice(ORIGIN.length));
      for (const u of sub.matchAll(/<url>([\s\S]*?)<\/url>/g)) {
        entries.push({ loc: u[1]?.match(/<loc>([^<]+)<\/loc>/)?.[1] ?? '', lastmod: u[1]?.match(/<lastmod>([^<]+)<\/lastmod>/)?.[1] });
      }
    }
    // Rule pages carry their own lastModified (Task 13); the others carry the release date.
    const data = entries.filter((e) => e.loc.startsWith(`${ORIGIN}/vendors/`) || e.loc === `${ORIGIN}/rules/`);
    expect(data.length).toBe(1 + DATA.vendors.length + 1);
    for (const e of data) expect({ loc: e.loc, lastmod: e.lastmod?.slice(0, 10) }).toEqual({ loc: e.loc, lastmod: DATA.build.releaseDate });
  });

  test('link integrity: every /vendors/ link anywhere in dist points at a built page with its anchor', () => {
    let seen = 0;
    const withRules = new Set<string>();
    for (const f of htmlFiles()) {
      for (const h of hrefsOf(readFileSync(f, 'utf8')).filter((x) => x === '/vendors/' || x.startsWith('/vendors/'))) {
        seen++;
        if (h.endsWith('#rules')) withRules.add(h);
        expect({ f: relative(DIST, f), h, ok: vendorLinkResolves(h) }).toEqual({ f: relative(DIST, f), h, ok: true });
      }
    }
    expect(seen).toBeGreaterThan(DATA.rules.length);
    expect(withRules.size).toBe(DATA.vendors.length);
  });
});

// ---------- Navigation, rule links, redirect removal, sitemap dates (Task 13) ----------

function navCurrent(html: string): string[] {
  const nav = between(html, /<nav class="nav" aria-label="Main">/, '</nav>');
  return [...nav.matchAll(/<a href="([^"]+)" aria-current="page"/g)].map((m) => m[1] ?? '');
}

function navHrefs(html: string): string[] {
  const nav = between(html, /<nav class="nav" aria-label="Main">/, '</nav>');
  return [...nav.matchAll(/<a href="([^"]+)"/g)].map((m) => m[1] ?? '');
}


test('CISCO-DATA-003 surfaces the MTU trade-off in findings and remediation', () => {
  const rule = rulePage('CISCO-DATA-003');
  expect(decode(rule)).toContain('IPv4 Path MTU Discovery');
  expect(decode(rule)).toContain('keep ICMP unreachables enabled by default');
  for (const file of ['index.html', 'play/index.html']) {
    expect(decode(read(file))).toMatch(/(?:assess IPv4 Path MTU Discovery|impact on IPv4 Path MTU Discovery has been assessed)/);
  }
});

describe('navigation and rule links (Task 13)', () => {
  test('the header has Quickstart, Playground, Rules, Vendors, CI and Community, internal and in that order; About is not in it', () => {
    const html = read('index.html');
    expect(navHrefs(html)).toEqual(['/guides/first-config-check/', '/play/', '/rules/', '/vendors/', '/ci/', '/community/']);
    // The live editor is already open on home. Other pages retain the mobile shortcut.
    expect(html).not.toContain('class="head-quick"');
    expect(read('rules/index.html')).toContain('<a class="head-quick" href="/play/">Playground</a>');
    expect(html).not.toContain('class="head-quick" href="/#install"');
    const aux = between(html, /<div class="head-aux">/, '</div>');
    expect([...aux.matchAll(/href="([^"]+)"/g)].map((m) => m[1])).toEqual(['https://docs.sentriflow.com.au/', '/github']);
  });

  test('the header marks the current section: catalogue and rule pages "Rules", vendor pages "Vendors", community "Community"', () => {
    expect(navCurrent(read('rules/index.html'))).toEqual(['/rules/']);
    for (const rule of DATA.rules) expect(navCurrent(rulePage(rule.id))).toEqual(['/rules/']);
    expect(navCurrent(read('vendors/index.html'))).toEqual(['/vendors/']);
    expect(navCurrent(read('vendors/cisco-ios/index.html'))).toEqual(['/vendors/']);
    expect(navCurrent(read('community/index.html'))).toEqual(['/community/']);
    expect(navCurrent(read('play/index.html'))).toEqual(['/play/']);
    expect(navCurrent(read('ci/index.html'))).toEqual(['/ci/']);
    expect(navCurrent(read('index.html'))).toEqual(['/play/']);
    expect(navCurrent(read('guides/first-config-check/index.html'))).toEqual(['/guides/first-config-check/']);
    expect(navCurrent(read('privacy/index.html'))).toEqual([]);
  });

  test('the footer Tool column links Playground, Rules, Vendors and CI inside the site, and Install', () => {
    const foot = between(read('index.html'), /<footer class="site-foot">/, '</footer>');
    const tool = between(foot, /<h2>Tool<\/h2>/, '</ul>');
    const hrefs = [...tool.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    expect(hrefs.slice(0, 4)).toEqual(['/play/', '/rules/', '/vendors/', '/ci/']);
    expect(hrefs).toContain('/#install');
  });

  test('no page links the rule catalogue in the docs', () => {
    const offenders: string[] = [];
    for (const f of htmlFiles()) if (readFileSync(f, 'utf8').includes('docs.sentriflow.com.au/rules')) offenders.push(relative(DIST, f));
    expect(offenders).toEqual([]);
  });

  test('the footer of every page and the About page name the build the same way (review I1)', () => {
    const label = buildLabel(DATA.build);
    for (const file of htmlFiles()) {
      const html = readFileSync(file, 'utf8');
      if (!html.includes('class="foot-legal"')) continue;
      expect({ file: relative(DIST, file), ok: html.includes(`Built from ${label} &middot; ${DATA.build.date}`) }).toEqual({ file: relative(DIST, file), ok: true });
    }
    expect(decode(read('about/index.html'))).toContain(`counted from the source this site was built from: ${label}.`);
    if (DATA.build.tag === undefined) expect(label).toContain('a development build after');
  });

  test('the home page offers the live sample and the full catalogue', () => {
    const html = read('index.html');
    expect(html).toContain('id="play-data"');
    expect(html).toContain('id="cfg"');
    expect(html).toContain('href="/rules/"');
  });

  test('every home-demo rule id links to /rules/<ID>/, and that page is built', () => {
    const html = read('index.html');
    const ids = [...html.matchAll(/<a class="f-rule" href="([^"]+)" target="_blank">([^<]+)<span/g)];
    expect(ids.length).toBeGreaterThan(0);
    for (const m of ids) {
      expect(m[1]).toBe(`/rules/${m[2]}/`);
      expect(existsSync(join(DIST, 'rules', m[2] ?? '', 'index.html'))).toBe(true);
    }
  });

  test('the 404 page links the catalogue inside the site', () => {
    const html = read('404.html');
    expect(html).toContain('href="/rules/"');
    expect(html).not.toContain('docs.sentriflow.com.au/rules');
  });
});

describe('home page, full (plan 1b Task 8)', () => {
  const html = (): string => read('index.html');
  /** Visible text: scripts, styles, <pre> and <code> removed, tags stripped. */
  const prose = (): string =>
    decode(
      html()
        .replace(/<(script|style)\b[\s\S]*?<\/\1>/g, ' ')
        .replace(/<pre\b[\s\S]*?<\/pre>/g, ' ')
        .replace(/<code\b[\s\S]*?<\/code>/g, ' ')
        .replace(/<[^>]+>/g, ''),
    );
  const section = (id: string): string => between(html(), new RegExp(`<section[^>]*aria-labelledby="${id}"`), '</section>');
  const tier1 = DATA.vendors.filter((v) => v.tier === 'tier1');
  const word = (n: number): string => ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten'][n] ?? String(n);

  test('the primary action checks the editor in place', () => {
    expect(html()).toContain('<button class="btn btn-primary" id="check"');
    expect(html()).not.toContain('Try it on a config');
    expect(html()).toContain('Nothing you paste leaves this page.');
    expect(html()).toContain('id="install"');
  });

  test('the description mentions the browser and keeps the length', () => {
    const d = decode(html().match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    expect(d).toBe('Open-source linter for Cisco, Juniper, Arista and Palo Alto configs. Paste a config in the browser or run the CLI. Findings include line numbers and fixes.');
    expect(d.length).toBeLessThanOrEqual(155);
  });

  test('"Check it yourself" shows the numbers from the data and four claims', () => {
    const s = decode(section('check-h'));
    expect(s).toContain(`run on ${DATA.corpus.deviceFiles} public lab and example device configurations from ${DATA.corpus.sources} open repositories. ${word(tier1.length)} platforms meet the Tier 1 bar`);
    expect((section('check-h').match(/<li>/g) ?? []).length).toBe(4);
    expect(section('check-h')).toContain('<a class="more" href="/corpus/">Corpus results and method</a>');
    expect(section('check-h')).toContain('<a class="more" href="/play/#verify">How to verify it</a>');
    const claim4 = section('check-h').split('<li>')[4] ?? '';
    expect(claim4).toContain('It says what it does not do');
    expect(claim4).toContain('<a class="more" href="/compare/">Where it fits</a>');
  });

  test('claim 2 names the CLI and the extension only when each is true', () => {
    const base = 'Each rule has a permanent address with a config that fails, a config that passes, the exact message, and how to fix or suppress it.';
    expect(claim2('0.11.0', true)).toBe(`${base} The CLI and the extension link to it.`);
    expect(claim2('0.11.0', false)).toBe(`${base} The CLI links to it.`);
    expect(claim2('0.10.9', true)).toBe(base);
    expect(claim2('0.11.0-rc.1', true)).toBe(base);
    // The built page follows the data and the flag.
    const shown = decode(section('check-h'));
    expect(shown).toContain(claim2(DATA.build.version, VSCODE_RULE_LINKS));
    expect(shown.includes('The CLI and the extension link to it.')).toBe(versionAtLeast(DATA.build.version, '0.11.0') && VSCODE_RULE_LINKS);
  });

  test('the version compare ranks a prerelease below its release', () => {
    const cases: [string, boolean][] = [['0.11.0-rc.1', false], ['0.11.0', true], ['0.11.1', true], ['0.10.9', false], ['1.0.0', true], ['0.11.0+build.5', true], ['v0.12.0', true], ['not a version', false]];
    for (const [v, ok] of cases) expect({ v, ok: versionAtLeast(v, '0.11.0') }).toEqual({ v, ok });
    expect(versionAtLeast('0.11.0-rc.2', '0.11.0-rc.1')).toBe(true);
    expect(versionAtLeast('0.11.0-rc.1', '0.11.0-rc.1')).toBe(true);
    expect(versionAtLeast('0.11.0-rc.1', '0.11.0-rc.2')).toBe(false);
    expect(versionAtLeast('0.11.0-rc.10', '0.11.0-rc.9')).toBe(true);
    expect(versionAtLeast('0.11.0-rc', '0.11.0-rc.1')).toBe(false);
  });

  test('the VS Code card follows the rule-links flag', () => {
    const way = between(html(), /<h3>In VS Code<\/h3>/, '</article>');
    const linked = 'Findings appear as you type. The rule id in each one links to its page, so the explanation is one click from the squiggle.';
    expect(decode(way).includes(linked)).toBe(VSCODE_RULE_LINKS);
    expect(decode(way).includes('in the Problems panel and as squiggles')).toBe(!VSCODE_RULE_LINKS);
    expect(decode(way)).toContain(VSCODE_RULE_LINKS ? linked : 'Findings appear as you type, with the rule id and the line');
  });

  test('"Set up CI" links the CI page', () => {
    const m = html().match(/<a class="(more(?: ext)?)" href="([^"]+)">Set up CI<\/a>/);
    expect(m?.[2]).toBe('/ci/');
    expect(m?.[1]).toBe('more');
  });

  test('the platform table lists Tier 1, then Experimental with at least 5 device files, each linking its vendor page', () => {
    const expected = [...tier1, ...DATA.vendors.filter((v) => v.tier === 'experimental' && (v.corpus?.deviceFiles ?? 0) >= 5)];
    const table = between(section('vendors-h'), /<table>/, '</table>');
    const rows = [...table.matchAll(/<tr><th scope="row"><a href="([^"]+)">([^<]+)<\/a><\/th>([\s\S]*?)<\/tr>/g)];
    expect(rows.map((m) => [m[1], decode(m[2] ?? '')])).toEqual(expected.map((v) => [`/vendors/${v.id}/`, v.name]));
    for (const [i, v] of expected.entries()) {
      const cells = [...(rows[i]?.[3] ?? '').matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map((c) => (c[1] ?? '').replace(/<[^>]+>/g, '').trim());
      expect({ id: v.id, tested: cells[1], rules: cells[3] }).toEqual({ id: v.id, tested: String(v.corpus?.deviceFiles ?? 0), rules: String(v.ruleCount) });
    }
    // Tier 1 first.
    const tiers = expected.map((v) => v.tier);
    expect(tiers).toEqual([...tiers].sort((a, b) => Number(b === 'tier1') - Number(a === 'tier1')));
  });

  test('the labels aside names the other Experimental platforms, what is not supported, and links /vendors/', () => {
    const aside = decode(between(section('vendors-h'), /<div class="aside-note">/, '</div>'));
    const shown = new Set(DATA.vendors.filter((v) => v.tier === 'experimental' && (v.corpus?.deviceFiles ?? 0) >= 5).map((v) => v.id));
    for (const v of DATA.vendors.filter((x) => x.tier === 'experimental')) expect({ id: v.id, named: aside.includes(v.name) }).toEqual({ id: v.id, named: !shown.has(v.id) });
    expect(aside).toContain('Not supported yet: Cisco ASA and IOS-XR.');
    expect(section('vendors-h')).toContain('<a class="more" href="/vendors/">All platforms and known gaps</a>');
  });

  test('no counts with a plus, "trusted by" or stars in the visible text', () => {
    expect(/\b\d+\+|trusted by|stars?\b/i.test(prose())).toBe(false);
  });

  test('home links to the corpus, CI and comparison', () => {
    const hrefs = [...html().matchAll(/href="([^"]+)"/g)].map((m) => m[1] ?? '');
    expect(hrefs).toContain('/ci/');
    expect(hrefs).toContain('/corpus/');
    expect(hrefs).toContain('/compare/');
  });
});

describe('Share a config page (decision 0024)', () => {
  const html = read('community/share-config/index.html');
  const text = decode(html.replace(/<(script|style)[\s\S]*?<\/\1>/g, ' ').replace(/<[^>]+>/g, ' '));
  const article = html.match(/<article[\s\S]*?<\/article>/)?.[0] ?? '';
  const headings = [...article.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => decode((m[1] ?? '').replace(/<[^>]+>/g, '')).trim());

  test('title, one H1 and the sections in order', () => {
    expect(decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '')).toBe('Share a config: test data for the parser and rules | SentriFlow');
    expect(decode(html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/)?.[1] ?? '')).toBe('Share a config');
    expect(headings).toEqual(['Why', '1. Sanitise it on your machine', 'What is replaced', 'What is kept', '2. Read it yourself', '3. Open the issue form', 'Licence', 'What happens next']);
  });

  test('the "Open the issue form" button is there only when SHARE_CONFIG is on; off, one sentence says the form opens later', () => {
    const anchors = [...article.matchAll(/<a\b[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g)].map((m) => ({ href: decode(m[1] ?? ''), text: decode((m[2] ?? '').replace(/<[^>]+>/g, '')).trim() }));
    const form = anchors.filter((a) => a.href.includes('template=share-config') || a.text === 'Open the issue form');
    expect(form).toEqual(SHARE_CONFIG ? [{ href: siteLinks.shareConfig, text: 'Open the issue form' }] : []);
    expect(html.includes('template=share-config')).toBe(SHARE_CONFIG);
    expect(text.includes('The form opens in a later release.')).toBe(!SHARE_CONFIG);
  });

  test('says that a contributed config is sanitised with descriptions and comments replaced', () => {
    expect(text.replace(/\s+/g, ' ')).toContain('A config you contribute must have its descriptions and comments replaced: leave "Keep descriptions and comments" unticked in the playground, and do not pass --keep-text on the command line.');
  });

  test('says that only a pasted config is read and that a config over GitHub\'s limit cannot be shared yet', () => {
    expect(text).toContain('An attached file is not read, and a config longer than GitHub allows in an issue (65,536 characters) cannot be shared this way yet.');
  });

  test('holds the CLI command and the CC0 link', () => {
    expect(text).toContain('sentriflow sanitize');
    expect(text).toContain('Sanitise to share');
    expect(html).toContain('https://creativecommons.org/publicdomain/zero/1.0/');
  });

  test('says what is kept, without promising more than the sanitiser does', () => {
    for (const word of ['AS numbers', 'NTP', 'DNS resolvers', 'interfaces, VLANs, VRFs, zones, policies and objects', 'counts what was replaced by category, never by value', 'GitHub keeps the edit history', 'you cannot take it back']) expect(text).toContain(word);
  });

  test('names all five kept SNMP communities in both lists', () => {
    for (const c of ['public', 'private', 'community', 'snmp', 'default']) expect({ c, n: html.split(`<code>${c}</code>`).length - 1 }).toEqual({ c, n: 2 });
  });

  test('copy rules: no exclamation mark, no "simply", "just" or "easily"', () => {
    expect(text.includes('!')).toBe(false);
    for (const w of ['simply', 'just', 'easily']) expect({ w, found: new RegExp(`\\b${w}\\b`, 'i').test(text) }).toEqual({ w, found: false });
  });

  test('the community page offers the issue form only when SHARE_CONFIG is on', () => {
    const community = decode(read('community/index.html'));
    expect(community.includes('share it through an issue form')).toBe(SHARE_CONFIG);
    expect(community.includes('Never upload a real config')).toBe(!SHARE_CONFIG);
  });
});

describe('titles and descriptions of every indexable page (rulings C2, C3)', () => {
  const pages = ['/', '/play/', '/ci/', '/community/', '/privacy/', '/legal/', '/rules/', '/vendors/', ...DATA.vendors.map((v) => `/vendors/${v.id}/`), ...INDEXABLE_RULES];
  test.each(pages)('%s', (path) => {
    const html = read(pageFile(path));
    const title = decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
    const description = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    if (path === '/') expect(title).toBe('Open-Source Network Configuration Linter | SentriFlow');
    expect(title.endsWith(' | SentriFlow')).toBe(true);
    expect({ path, n: description.length >= 110 && description.length <= 155 }).toEqual({ path, n: true });
  });

  test('About is exempt from the title suffix but its description keeps the length', () => {
    const html = read('about/index.html');
    expect(decode(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '')).toBe('About SentriFlow');
    const description = decode(html.match(/<meta name="description" content="([^"]*)">/)?.[1] ?? '');
    expect(description.length).toBeGreaterThanOrEqual(110);
    expect(description.length).toBeLessThanOrEqual(155);
  });
});

describe('sitemap lastmod (ruling C5, Task 13)', () => {
  const entries = sitemapEntries(DIST);
  const byPath = (path: string): SitemapEntry | undefined => entries.find((e) => e.loc === `${ORIGIN}${path}`);

  test('every <url> has a <lastmod> in ISO form', () => {
    expect(entries.length).toBeGreaterThan(0);
    for (const e of entries) expect({ loc: e.loc, ok: /^\d{4}-\d{2}-\d{2}(T[\d:.]+Z)?$/.test(e.lastmod ?? '') }).toEqual({ loc: e.loc, ok: true });
  });

  test('rule pages use rule.lastModified; removed pages are not listed', () => {
    for (const x of DATA.rules.filter((q) => q.indexable)) {
      expect({ id: x.id, lastmod: byPath(`/rules/${x.id}/`)?.lastmod?.slice(0, 10) }).toEqual({ id: x.id, lastmod: x.lastModified.slice(0, 10) });
    }
    for (const x of DATA.removed) expect(byPath(`/rules/${x.id}/`)).toBeUndefined();
  });

  test('vendor pages, the vendors index and the catalogue use the release date', () => {
    for (const p of ['/rules/', '/vendors/', ...DATA.vendors.map((v) => `/vendors/${v.id}/`)]) {
      expect({ p, lastmod: byPath(p)?.lastmod?.slice(0, 10) }).toEqual({ p, lastmod: DATA.build.releaseDate });
    }
  });

  test('static pages use the git last-commit date of their source file, else the release date (always in a shallow clone)', () => {
    const shallow = isShallowRepository(REPO);
    const sources: Record<string, string> = {
      '/': 'index.astro',
      '/play/': 'play/index.astro',
      '/compare/': 'compare/index.astro',
      '/corpus/': 'corpus/index.astro',
      '/community/': 'community/index.astro',
      '/privacy/': 'privacy/index.astro',
      '/legal/': 'legal/index.astro',
      // Listed only once SHARE_CONFIG is on.
      ...(SHARE_CONFIG ? { '/community/share-config/': 'community/share-config/index.astro' } : {}),
    };
    for (const [path, src] of Object.entries(sources)) {
      const git = Bun.spawnSync(['git', 'log', '-1', '--format=%cs', '--', join('packages', 'site', 'src', 'pages', src)], { cwd: REPO });
      const date = !shallow && git.exitCode === 0 ? git.stdout.toString().trim() : '';
      expect({ path, lastmod: byPath(path)?.lastmod?.slice(0, 10) }).toEqual({ path, lastmod: date || DATA.build.releaseDate });
    }
  });
});

describe('share images (Task 14, site design 6.5)', () => {
  /** The 8-byte PNG signature; IHDR width and height follow at offsets 16 and 20. */
  const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

  test('every page names an absolute /og/ PNG that exists, is 1200 x 630, and has alt text', () => {
    const failures: string[] = [];
    let seen = 0;
    for (const file of htmlFiles()) {
      const html = readFileSync(file, 'utf8');
      const page = relative(DIST, file);
      seen++;
      const image = html.match(/<meta property="og:image" content="([^"]*)"/)?.[1];
      if (!image || !new RegExp(`^${ORIGIN}/og/[^"]+\\.png$`).test(image)) {
        failures.push(`${page}: og:image ${image ?? 'missing'}`);
        continue;
      }
      if (!/<meta property="og:image:width" content="1200"/.test(html)) failures.push(`${page}: og:image:width`);
      if (!/<meta property="og:image:height" content="630"/.test(html)) failures.push(`${page}: og:image:height`);
      if (!/<meta property="og:image:alt" content="[^"]+"/.test(html)) failures.push(`${page}: og:image:alt`);
      if (!/<meta name="twitter:card" content="summary_large_image"/.test(html)) failures.push(`${page}: twitter:card`);
      const png = join(DIST, image.slice(ORIGIN.length));
      if (!existsSync(png)) {
        failures.push(`${page}: ${image} not in dist`);
        continue;
      }
      const head = readFileSync(png).subarray(0, 24);
      if (!PNG.every((b, i) => head[i] === b)) failures.push(`${page}: not a PNG`);
      else if (head.readUInt32BE(16) !== 1200 || head.readUInt32BE(20) !== 630) failures.push(`${page}: ${head.readUInt32BE(16)}x${head.readUInt32BE(20)}`);
    }
    expect(seen).toBeGreaterThan(500);
    expect(failures).toEqual([]);
  });

  test('every rule, vendor and static page has its own image', () => {
    const urls = new Set<string>();
    for (const file of htmlFiles()) {
      const image = readFileSync(file, 'utf8').match(/<meta property="og:image" content="([^"]*)"/)?.[1];
      if (image) urls.add(image);
    }
    expect(urls.size).toBe(htmlFiles().length);
    for (const r of DATA.rules) expect(urls.has(`${ORIGIN}/og/rules/${r.id}.png`)).toBe(true);
    for (const v of DATA.vendors) expect(urls.has(`${ORIGIN}/og/vendors/${v.id}.png`)).toBe(true);
    expect(urls.has(`${ORIGIN}/og/index.png`)).toBe(true);
    expect(urls.has(`${ORIGIN}/og/play.png`)).toBe(true);
    expect(urls.has(`${ORIGIN}/og/ci.png`)).toBe(true);
  });

  test('the alt text repeats the card text: rule id, severity word and platform', () => {
    const rule = DATA.rules.find((r) => r.title !== undefined);
    expect(rule).toBeDefined();
    const html = read(`rules/${rule?.id}/index.html`);
    const alt = decode(html.match(/<meta property="og:image:alt" content="([^"]*)"/)?.[1] ?? '');
    expect(alt).toContain(rule?.id ?? '');
    expect(alt).toContain(rule?.level ?? '');
  });

  test('no font file is served (fonts are a build dependency only)', () => {
    const fonts: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else if (/\.(woff2?|ttf|otf|eot)$/i.test(name)) fonts.push(relative(DIST, full));
      }
    };
    walk(DIST);
    expect(fonts).toEqual([]);
  });
});

describe('CI page (Task 9)', () => {
  const html = read('ci/index.html');
  const text = decode(html);
  const release = releasedCiVersion(DATA.build);
  const SNIPPETS = ['github-actions', 'github-consistency', 'gitlab-ci', 'pre-commit', 'docker'] as const;

  test.each([...SNIPPETS, 'github-job-log'] as const)('the %s snippet is displayed and copied with the same release pins', (name) => {
    const snippet = name === 'github-job-log' ? readGithubLogSnippet(DATA.build)
      : name === 'github-consistency' ? readSnippet(name)
        : readCiSnippet(name, DATA.build);
    expect(snippet.text.length).toBeGreaterThan(0);
    const unescape = (v: string): string => v.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    // An attribute value may contain ">", so match its closing quote.
    const copies = [...html.matchAll(/data-copy="([^"]*)"/g)].map((m) => unescape(m[1] ?? ''));
    expect(copies).toContain(snippet.text);
    // The block shows it: one span per line in a file panel, the text itself in the terminal block.
    const block = name === 'docker'
      ? decode(html.match(/<pre[^>]*aria-label="Docker command"[^>]*>([\s\S]*?)<\/pre>/)?.[1] ?? '')
      : [...html.matchAll(/<span class="l">([^<]*)<\/span>/g)].map((m) => unescape(m[1] ?? '')).join('\n');
    expect(block).toContain(snippet.text);
  });

  test('"Each alert links to the rule\'s page" shows only once the CLI emits rule links', () => {
    expect(ruleLinksShipped('0.11.0-rc.1')).toBe(false);
    expect(ruleLinksShipped('0.10.0')).toBe(false);
    expect(ruleLinksShipped('0.11.0')).toBe(true);
    expect(text.includes("Each alert links to the rule's page on this site.")).toBe(release !== undefined && ruleLinksShipped(release));
  });

  test('the CI page distinguishes a release engine from a development checkout', () => {
    expect(text).toContain(release
      ? `The examples use SentriFlow v${release}, the engine release used by this site.`
      : 'This site shows results from a development engine. The setup examples use published versions and may produce different results.');
  });

  test('the homepage and automation guide show the same SentriFlow Action as the CI page', () => {
    const step = /^\s*- (uses: sentriflow\/sentriflow@\S+)$/m.exec(readCiSnippet('github-actions', DATA.build).text)?.[1];
    if (!step) throw new Error('SentriFlow Action step missing from the CI example');
    expect(text).toContain(step);
    expect(decode(read('index.html'))).toContain(step);
    expect(decode(read('guides/automating-network-compliance/index.html'))).toContain(step);
  });

  test('one H1 and a jump link to each setup section in order', () => {
    expect((html.match(/<h1[\s>]/g) ?? []).length).toBe(1);
    const h2 = [...html.matchAll(/<h2 id="([^"]+)">([^<]+)<\/h2>/g)].map((m) => [m[1], m[2]]);
    expect(h2).toEqual([
      ['github-actions', 'GitHub Actions'],
      ['consistency', 'Enforce configuration consistency'],
      ['gitlab-ci', 'GitLab CI'],
      ['pre-commit', 'pre-commit'],
      ['docker', 'Docker, or any other CI'],
      ['output', 'What the output looks like'],
      ['accepting', 'Accepting a finding'],
    ]);
    const jump = between(html, /<p class="jump">/, '</p>');
    expect([...jump.matchAll(/href="([^"]+)"/g)].map((m) => m[1])).toEqual(['#github-actions', '#consistency', '#gitlab-ci', '#pre-commit', '#docker']);
  });

  test('"What the output looks like" is the home page transcript, character for character', () => {
    const pre = (page: string): string => decode(page.match(/<pre[^>]*aria-label="Terminal output"[^>]*>([\s\S]*?)<\/pre>/)?.[1] ?? '');
    const shown = pre(html);
    expect(shown.length).toBeGreaterThan(100);
    expect(shown).toBe(pre(read('index.html')));
  });

  test('the only script is /copy.js, and there are no tabs or images', () => {
    expect([...html.matchAll(/<script\b[^>]*\ssrc="([^"]+)"/g)].map((m) => m[1])).toEqual(['/copy.js']);
    expect(html).not.toContain('role="tab"');
    expect(html).not.toContain('<img');
  });

  test('the notes and the exit codes line are present; the docs links use the docs host', () => {
    expect(text).toContain('Private and internal repositories need GitHub Code Security enabled.');
    expect(text).toContain('add fail-on: never under with. Scan errors still fail the check.');
    expect(text).toContain('Exit codes: 0 all configured gates pass');
    const article = between(html, /<article class="prose">/, '</article>');
    const docs = [...article.matchAll(/href="(https:\/\/docs\.sentriflow\.com\.au[^"]*)"/g)].map((m) => m[1]);
    expect(docs).toEqual([
      'https://docs.sentriflow.com.au/integrations/github-actions/',
      'https://docs.sentriflow.com.au/integrations/github-actions/#enforce-configuration-consistency',
      'https://docs.sentriflow.com.au/integrations/gitlab-ci/',
      'https://docs.sentriflow.com.au/integrations/docker-pre-commit/',
      'https://docs.sentriflow.com.au/integrations/docker-pre-commit/',
      'https://docs.sentriflow.com.au/cli/suppressions/',
    ]);
  });

  test('is in the sitemap, and the playground and home link it', () => {
    expect(INDEXED).toContain('/ci/');
    expect(read('play/index.html')).toContain('href="/ci/"');
    expect(read('index.html')).toContain('href="/ci/"');
  });
});

test('changelog HTML and RSS include every dated release in source order with stable permalinks', () => {
  const html = read('changelog/index.html');
  const rss = read('changelog/rss.xml');
  const releases = [...readFileSync(join(REPO, 'CHANGELOG.md'), 'utf8').matchAll(/^## \[([\d.]+)\] - (\d{4}-\d{2}-\d{2})/gm)];
  expect(releases.length).toBeGreaterThan(0);
  expect(html).toContain('<link rel="alternate" type="application/rss+xml"');
  expect(html).toContain('href="/changelog/rss.xml"');
  expect(read('community/index.html')).toContain('href="/changelog/rss.xml"');
  expect(read('index.html')).toContain('href="/changelog/"');
  expect(html).not.toContain('[Unreleased]');
  expect(rss).not.toContain('[Unreleased]');
  expect(rss).toContain('<rss version="2.0"');
  const items = rss.split('<item>').slice(1);
  expect(items).toHaveLength(releases.length);
  expect([...html.matchAll(/<h2 id="v([\d.]+)"/g)].map((m) => m[1])).toEqual(releases.map((r) => r[1]));
  for (const [i, [, version, date]] of releases.entries()) {
    const link = `${ORIGIN}/changelog/#v${version}`;
    expect(items[i]).toContain(`<link>${link}</link>`);
    expect(items[i]).toContain(`<guid isPermaLink="true">${link}</guid>`);
    expect(items[i]).toContain(`<pubDate>${new Date(`${date}T00:00:00Z`).toUTCString()}</pubDate>`);
    expect(items[i]).toContain('&lt;li&gt;');
  }
});

describe('public corpus snapshot', () => {
  test('dates the run, identifies the engine and explains the sample', () => {
    const html = read('corpus/index.html');
    const text = decode(html);
    expect(text).toContain(DATA.corpus.date);
    expect(text).toContain(DATA.corpus.engineCommit);
    expect(text).toContain(`${DATA.corpus.deviceFiles} complete device configurations`);
    expect(text).toContain(`${DATA.corpus.sources} public repositories`);
    expect(text).toContain('These are public lab and example configurations, not production networks.');
    expect(text).toContain(`fewer than ${DATA.corpus.minFilesForRate}`);
    expect(html).toContain('href="https://github.com/sentriflow/sentriflow/blob/main/docs/corpus-results.md"');
    expect(html).toContain('href="/vendors/"');
    expect(read('index.html')).toContain('href="/corpus/"');
  });

  test('shows the most widespread finding for each adequately sampled platform, with its denominator', () => {
    const rows = [...read('corpus/index.html').matchAll(/<tr data-v="([^"]+)">([\s\S]*?)<\/tr>/g)];
    const sampled = DATA.vendors.filter((v) => v.corpus);
    expect(rows.map((m) => m[1]).sort()).toEqual(sampled.map((v) => v.id).sort());
    for (const v of sampled) {
      const row = rows.find((m) => m[1] === v.id)?.[2] ?? '';
      expect(row).toContain(`href="/vendors/${v.id}/"`);
      expect(row).toContain(`<td class="num">${v.corpus?.deviceFiles}</td>`);
      const counts = DATA.rules.flatMap((r) => {
        const p = r.prevalence[v.id];
        return p && p.applicableFiles >= MIN_FILES && p.filesFired > 0 ? [p.filesFired] : [];
      });
      if (!counts.length) {
        expect(row).not.toContain('/rules/');
        continue;
      }
      const id = row.match(/href="\/rules\/([^/]+)\/"/)?.[1];
      const p = DATA.rules.find((r) => r.id === id)?.prevalence[v.id];
      expect(p?.filesFired).toBe(Math.max(...counts));
      expect(decode(row)).toContain(`${p?.filesFired} of ${p?.applicableFiles}`);
    }
  });
});

test('comparison links each task and tool explanation to the project documentation', () => {
  const html = read('compare/index.html');
  expect(html).toContain('<h1>Where SentriFlow fits</h1>');
  expect(html).toContain('<title>Where SentriFlow fits next to Batfish, Nipper and others</title>');
  expect(html).toMatch(/Last reviewed <time datetime="\d{4}-\d{2}-\d{2}"/);
  expect(html).toContain('/edit/main/packages/site/src/pages/compare/index.astro');
  expect(html).toContain('href="/play/"');
  expect(html).toContain('href="/ci/"');
  const table = html.match(/<tbody>([\s\S]*?)<\/tbody>/)?.[1] ?? '';
  const tools = [
    ['Batfish', 'batfish.readthedocs.io'], ['Nipper', 'docs.titania.com'],
    ['ciscoconfparse2', 'github.com/mpenning/ciscoconfparse2'], ['Oxidized', 'github.com/ytti/oxidized'],
    ['RANCID', 'www.shrubbery.net'], ['Nautobot Golden Config', 'docs.nautobot.com'],
    ['CIS-CAT Assessor', 'ssapi.docs.cisecurity.org'], ['Nessus', 'docs.tenable.com'],
  ] as const;
  for (const [name, host] of tools) {
    const row = table.split('</tr>').find((r) => r.includes(`>${name}</a>`));
    expect(row).toContain(`href="https://${host}`);
    const section = html.split('</section>').find((s) => s.includes(`>${name}</h2>`));
    expect(section).toContain(`href="https://${host}`);
  }
});
