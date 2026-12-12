/**
 * Framework pages and related controls in both flag states (plan 1C Tasks 11
 * and 12, preflight B12). The real dist/ is built in the state flags.mjs sets
 * (FRAMEWORKS_PUBLISHED, or SITE_FRAMEWORKS_PUBLISHED=1/0 for one build). This
 * file builds the site once more, from the same data file, in the other state
 * (test/frameworks-fixture.ts, into a temporary directory), then checks the
 * flag-on build and the flag-off build, whichever of the two each one is.
 *
 * The flag is on in flags.mjs, so dist/ publishes the three reviewed frameworks
 * and the fixture is the flag-off build. With SITE_FRAMEWORKS_PUBLISHED=0, dist/
 * is the flag-off build. The flag-on fixture publishes the reviewed frameworks
 * and includes a fixture framework under five rules to exercise that case.
 *
 * Needs src/data/site-data.json and the playground assets: run `bun run build` first (CI does).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { readChangelog } from '../src/lib/changelog';
import { FRAMEWORKS_PUBLISHED } from '../src/lib/flags.mjs';
import { RELATED_CONTROLS_INTRO, frameworkLabel, relatedControls } from '../src/lib/text';
import type { SiteData, SiteRule } from '../src/lib/types';
import { ORIGIN, bannedWordHits, brokenLinks, frameworkUiFiles, sitemapEntries } from './dist-checks';
import { frameworkPagesProblems } from './framework-pages';
import { SITE, SMALL, SMALL_RULES, buildSite, flagOffData, flagOnData } from './frameworks-fixture';
import { decode, expectedH2s, relatedControlsProblems, ruleH2s, section } from './related-controls';

const REPO = resolve(SITE, '..', '..');
const MAIN = join(SITE, 'dist');
const DATA_FILE = join(SITE, 'src', 'data', 'site-data.json');
if (!existsSync(DATA_FILE) || !existsSync(join(MAIN, 'index.html'))) {
  throw new Error('src/data/site-data.json or dist/ is missing: run `bun run build` in packages/site first');
}

const REAL = JSON.parse(readFileSync(DATA_FILE, 'utf8')) as SiteData;
/** The state dist/ was built in; the fixture is built in the other one. */
const MAIN_ON = FRAMEWORKS_PUBLISHED;
const FIXTURE = MAIN_ON ? flagOffData(REAL) : flagOnData(REAL);

let dir: string;
let fixtureDist: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'site-frameworks-'));
  fixtureDist = buildSite(FIXTURE, !MAIN_ON, dir);
}, 180_000);

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

interface Build {
  dist: string;
  data: SiteData;
  fixture: boolean;
}
const on = (): Build => (MAIN_ON ? { dist: MAIN, data: REAL, fixture: false } : { dist: fixtureDist, data: FIXTURE, fixture: true });
const off = (): Build => (MAIN_ON ? { dist: fixtureDist, data: FIXTURE, fixture: true } : { dist: MAIN, data: REAL, fixture: false });

const published = (data: SiteData): string[] => data.frameworks.filter((f) => f.published).map((f) => f.slug);
const page = (b: Build, path: string): string => readFileSync(join(b.dist, ...path.split('/').filter(Boolean), 'index.html'), 'utf8');
const shown = (data: SiteData, r: SiteRule): boolean => relatedControls(r, data.frameworks).refs.length > 0;
const find = (data: SiteData, pred: (r: SiteRule) => boolean, what: string): SiteRule => {
  const r = data.rules.find(pred);
  if (!r) throw new Error(`no rule in the site data that ${what}`);
  return r;
};

describe('the flag-on build: framework pages', () => {
  test('publishes the three reviewed frameworks and leaves the small fixture unpublished', () => {
    const b = on();
    expect(published(b.data)).toEqual(['nist-csf', 'pci-dss', 'cis']);
    if (b.fixture) {
      expect(b.data.frameworks.find((f) => f.slug === SMALL)?.ruleCount).toBe(SMALL_RULES);
    } else {
      expect(published(b.data)).toEqual(REAL.frameworks.filter((f) => f.ruleCount >= 5).map((f) => f.slug));
    }
  });

  test('every published framework has its page and an index entry; titles, disclaimer, rows, wording, footer and sitemap hold', () => {
    const b = on();
    expect(frameworkPagesProblems(b.dist, b.data, REPO)).toEqual([]);
  });

  test('the page checks are not vacuous: the flag-off build fails them for the flag-on data', () => {
    const b = on();
    const problems = frameworkPagesProblems(off().dist, b.data, REPO);
    expect(problems).toEqual(expect.arrayContaining(['/frameworks/: no page', ...published(b.data).map((s) => `/frameworks/${s}/: no page`)]));
    expect(problems.some((p) => p.startsWith('index.html: footer does not link /frameworks/'))).toBe(true);
    expect(problems.some((p) => p.startsWith('sitemap: '))).toBe(true);
  });

  test('a framework under five rules has no page and no index entry', () => {
    const b = on();
    const small = b.data.frameworks.filter((f) => f.ruleCount < 5).map((f) => f.slug);
    expect(small).toEqual(b.fixture ? [SMALL] : []);
    const index = page(b, '/frameworks/');
    for (const slug of small) {
      expect(existsSync(join(b.dist, 'frameworks', slug))).toBe(false);
      expect(index).not.toContain(`/frameworks/${slug}/`);
    }
  });

  test('every internal link of the build resolves, the framework pages and the links to them included', () => {
    expect(brokenLinks(on().dist)).toEqual([]);
  });

  test('no page uses a word banned in site prose, the mapping notes and titles now on show included', () => {
    expect(bannedWordHits(on().dist)).toEqual([]);
  });

  test('the sitemap lists the index and the framework pages', () => {
    const b = on();
    const locs = sitemapEntries(b.dist).map((e) => e.loc).filter((l) => l.includes('/frameworks/'));
    expect(locs.sort()).toEqual([`${ORIGIN}/frameworks/`, ...published(b.data).map((s) => `${ORIGIN}/frameworks/${s}/`)].sort());
  });

  test('the NIST CSF page lists NET-MGMT-001 under PR.DS-02 with the CSWP 29 title, checked against CSWP 29, and no note on its titles', () => {
    const html = page(on(), '/frameworks/nist-csf/');
    const body = /<tbody data-control="PR\.DS-02">([\s\S]*?)<\/tbody>/.exec(html)?.[1] ?? '';
    expect(body).toContain('<a class="mono" href="/rules/NET-MGMT-001/">NET-MGMT-001</a>');
    expect(decode(body.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ')).toContain('PR.DS-02 The confidentiality, integrity, and availability of data-in-transit are protected');
    const text = decode(html).replace(/\s+/g, ' ');
    expect(text).toContain('Checked against NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0 on');
    expect(html).toContain('href="https://doi.org/10.6028/NIST.CSWP.29"');
    // The titles are CSWP 29's own subcategory statements: no "our own labels" note, and no benchmark groups.
    expect(text).not.toContain('own short labels');
    expect(html).not.toContain('<h3 id=');
  });

  test('the PCI DSS page lists FGT-HARD-006 under 8.3.2, checked against PCI DSS v4.0.1, with the note that the titles are SentriFlow\'s own labels', () => {
    const b = on();
    expect(existsSync(join(b.dist, 'frameworks', 'pci-dss', 'index.html'))).toBe(true);
    const html = page(b, '/frameworks/pci-dss/');
    const text = decode(html).replace(/\s+/g, ' ');
    expect(text).toContain('PCI DSS v4.0.1: related SentriFlow rules');
    const body = /<tbody data-control="8\.3\.2">([\s\S]*?)<\/tbody>/.exec(html)?.[1] ?? '';
    expect(body).toContain('<a class="mono" href="/rules/FGT-HARD-006/">FGT-HARD-006</a>');
    expect(text).toContain('Checked against PCI DSS v4.0.1 (June 2024), PCI SSC Document Library on');
    expect(html).toContain('href="https://www.pcisecuritystandards.org/document_library/"');
    // The requirement titles are SentriFlow's labels, not PCI DSS text, and the page says so.
    expect(text).toContain("The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS.");
    // Left out (Telnet passes behind the Junos `protect:` prefix): no JSON-JUNOS-002 row under 2.2.7.
    const telnet = /<tbody data-control="2\.2\.7">([\s\S]*?)<\/tbody>/.exec(html)?.[1] ?? '';
    expect(telnet).toContain('href="/rules/NOKIA-SEC-002/"');
    expect(telnet).not.toContain('JSON-JUNOS-002');
    expect(html).not.toContain('<h3 id=');
  });
});

describe('the flag-on build: related controls on rule pages', () => {
  test('mapped rule pages show the section; the four rules exclusive to the small fixture framework show none', () => {
    const b = on();
    expect(b.data.rules.some((r) => r.indexable && shown(b.data, r))).toBe(true);
    // In the real flag-on build, the prerelease fixture covers incomplete mapped pages.
    if (b.fixture) expect(b.data.rules.some((r) => !r.indexable && shown(b.data, r))).toBe(true);
    const hidden = b.data.rules.filter((r) => r.frameworks.length > 0 && !shown(b.data, r)).map((r) => r.id);
    if (b.fixture) {
      expect(hidden.length).toBe(SMALL_RULES);
      for (const id of hidden) expect(page(b, `/rules/${id}/`)).not.toContain('Related controls');
    } else {
      expect(hidden).toEqual([]);
    }
  });

  test('every section shows its controls, sources, intro and disclaimer, and nothing it must not', () => {
    const b = on();
    expect(relatedControlsProblems(b.dist, b.data)).toEqual([]);
  });

  test('every rule page has "Related controls" between "How often it fires" and "How to suppress it", in both variants', () => {
    const b = on();
    for (const r of b.data.rules) {
      expect({ id: r.id, h2: ruleH2s(page(b, `/rules/${r.id}/`)) }).toEqual({ id: r.id, h2: expectedH2s(r, b.data.frameworks) });
    }
    const h2 = ruleH2s(page(b, `/rules/${find(b.data, (r) => r.indexable && shown(b.data, r), 'is indexable with related controls').id}/`));
    expect(h2[h2.indexOf('Related controls') - 1]).toBe('How often it fires');
    expect(h2[h2.indexOf('Related controls') + 1]).toBe('How to suppress it');
  });

  test('NET-MGMT-001 lists NIST CSF 2.0 PR.DS-02 under the intro, linked to the NIST CSF page', () => {
    const b = on();
    const sec = section(page(b, '/rules/NET-MGMT-001/'), 'controls');
    const text = decode(sec).replace(/\s+/g, ' ');
    expect(text).toContain(RELATED_CONTROLS_INTRO);
    expect(text).toContain('NIST Cybersecurity Framework 2.0');
    expect(text).toContain('PR.DS-02');
    expect(sec).toContain('href="/frameworks/nist-csf/"');
    // A NIST ref names no benchmark and no level.
    const nistRow = /<tr data-framework="nist-csf">([\s\S]*?)<\/tr>/.exec(sec)?.[1] ?? '';
    expect(nistRow).toContain('PR.DS-02');
    expect(nistRow).not.toContain('Level');
  });

  test('FGT-HARD-006 lists PCI DSS v4.0.1 8.3.2 under the intro, linked to the PCI DSS page', () => {
    const b = on();
    const sec = section(page(b, '/rules/FGT-HARD-006/'), 'controls');
    const text = decode(sec).replace(/\s+/g, ' ');
    expect(text).toContain(RELATED_CONTROLS_INTRO);
    expect(text).toContain('PCI DSS v4.0.1');
    expect(text).toContain('8.3.2');
    expect(sec).toContain('href="/frameworks/pci-dss/"');
    expect(text).toContain('Checked against PCI DSS v4.0.1 (June 2024), PCI SSC Document Library on');
    expect(text).not.toContain('Level');
  });

  test('the section has no entry in the "On this page" links', () => {
    const b = on();
    const html = page(b, `/rules/${find(b.data, (r) => r.indexable && shown(b.data, r), 'is indexable with related controls').id}/`);
    const jump = /<nav class="jump"[\s\S]*?<\/nav>/.exec(html)?.[0] ?? '';
    expect(jump).not.toBe('');
    expect(jump).not.toContain('#controls');
  });
});

describe('the flag-off build', () => {
  test('publishes no framework', () => {
    expect(published(off().data)).toEqual([]);
  });

  test('has no /frameworks/, no footer link and no sitemap entry for one', () => {
    const b = off();
    expect(frameworkPagesProblems(b.dist, b.data, REPO)).toEqual([]);
    expect(existsSync(join(b.dist, 'frameworks'))).toBe(false);
    expect(readFileSync(join(b.dist, 'index.html'), 'utf8')).not.toContain('href="/frameworks/"');
    expect(sitemapEntries(b.dist).filter((e) => e.loc.includes('/frameworks/'))).toEqual([]);
  });

  test('historical notes survive the flag-off build with no active framework links', () => {
    const html = page(off(), '/changelog/');
    const feed = readFileSync(join(off().dist, 'changelog', 'rss.xml'), 'utf8');
    for (const release of readChangelog(false)) expect(html.includes(release.html)).toBe(true);
    expect(html.includes('Related controls')).toBe(true);
    expect(feed.includes('Related controls')).toBe(true);
    expect(feed).not.toMatch(/href=(?:&quot;|")(?:https:\/\/www\.sentriflow\.com\.au)?\/frameworks\//);
  });

  test('no page exposes the related controls UI or links /frameworks/', () => {
    const b = off();
    const hits = frameworkUiFiles(b.dist);
    expect(hits.map((f) => relative(b.dist, f))).toEqual([]);
    expect(relatedControlsProblems(b.dist, b.data)).toEqual([]);
  });

  test('the related-controls checks catch the missing sections: for the flag-on data, every expected section is missing', () => {
    const data = on().data;
    const hidden = off();
    const hiddenIds = new Set(hidden.data.rules.map((r) => r.id));
    const expected = data.rules.flatMap((r) => {
      if (!hiddenIds.has(r.id)) return [`${r.id}: no page`];
      return shown(data, r) ? [`${r.id}: no Related controls section`] : [];
    });
    expect(expected.some((problem) => problem.endsWith(': no Related controls section'))).toBe(true);
    expect(relatedControlsProblems(hidden.dist, data)).toEqual(expected);
  });

  test('every internal link of the build resolves', () => {
    expect(brokenLinks(off().dist)).toEqual([]);
  });
});

describe('the framework labels the pages use (preflight C4)', () => {
  test('are the exact names and versions of the H1s and titles', () => {
    expect(REAL.frameworks.map(frameworkLabel)).toEqual(['NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1', 'CIS Benchmarks']);
  });
});
