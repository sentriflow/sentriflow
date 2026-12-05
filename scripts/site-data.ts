// Writes the site data file: everything the website knows about the
// engine, in one JSON file. The site reads that file and never the engine.
//
//   bun scripts/site-data.ts [--engine-root <dir>] [--out <file>]
//
// Engine root: --engine-root, else SENTRIFLOW_ENGINE_ROOT, else this repo. The
// deploy job sets it to a worktree of the latest release tag (scripts/site-engine-root.sh);
// content, the corpus summary, the home sample and the playground samples always come from this repo.
// Content directory: SENTRIFLOW_CONTENT_DIR, else packages/rules-default/content.
// Framework mappings are shown on rule pages only while FRAMEWORKS_PUBLISHED is on
// (packages/site/src/lib/flags.mjs; SITE_FRAMEWORKS_PUBLISHED=1 or =0 overrides it), and only
// for the frameworks in REVIEWED_FRAMEWORKS (packages/rules-default/src/reviewed-frameworks.mjs).
// --home-sample <file> exists for tests only.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { CorpusSummary } from './corpus/summary';
import { loadContent } from './site-data/content';
import { loadEngine, SiteDataError } from './site-data/engine';
import { buildFrameworks } from './site-data/framework-data';
import { loadFrameworks } from './site-data/frameworks';
import { buildHome } from './site-data/home';
import { buildSamples } from './site-data/samples';
import { buildUpcoming, prereleaseIds, removedIds, ruleHistory } from './site-data/history';
import { buildRules } from './site-data/rules';
import type { RuleHistory } from './site-data/history';
import type { SiteData } from './site-data/types';
import { buildVendors } from './site-data/vendors';
import { REVIEWED_FRAMEWORKS } from '../packages/rules-default/src/reviewed-frameworks.mjs';
import { FRAMEWORKS_PUBLISHED } from '../packages/site/src/lib/flags.mjs';

const REPO = resolve(import.meta.dir, '..');
const HOME_SAMPLE = 'tests/fixtures/site/edge-rtr-01.cfg';
const SAMPLES_DIR = 'tests/fixtures/site';

function git(root: string, args: string[]): { code: number; out: string } {
    const r = Bun.spawnSync(['git', '-C', root, ...args], { stdout: 'pipe', stderr: 'pipe' });
    return { code: r.exitCode, out: r.stdout.toString().trim() };
}

/**
 * The removed rules for this build, checked against the releases and the engine
 * root's rules (`active`, never an ambiently resolved rule list).
 *
 * - An id listed in removed-rules.yaml that the engine root still has is
 *   dropped for this build: a build from a release tag that predates the
 *   removal still ships the rule, so its page is the rule's own page.
 * - An id that shipped in a release and is not in the engine root must be
 *   listed; a listed id that never shipped in a release is an error.
 * - Without release tags (a shallow clone) only the first point applies.
 */
export function checkRemoved<T extends { id: string }>(listed: T[], history: RuleHistory, active: string[], engineRoot: string): T[] {
    const live = new Set(active);
    const removed = listed.filter((r) => !live.has(r.id));
    if (!history.latest) return removed;
    const expected = removedIds(history, active);
    const have = new Set(removed.map((r) => r.id));
    const want = new Set(expected);
    const missing = expected.filter((id) => !have.has(id));
    const extra = removed.filter((r) => !want.has(r.id)).map((r) => r.id);
    if (missing.length === 0 && extra.length === 0) return removed;
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`released but not in the engine, and not listed: ${missing.join(', ')}`);
    if (extra.length > 0) parts.push(`listed but never released: ${extra.join(', ')}`);
    throw new SiteDataError(`removed-rules.yaml does not match the releases and the engine at ${engineRoot}: ${parts.join('; ')}`);
}

export async function buildSiteData(engineRoot: string, contentDir: string, homeSample: string): Promise<SiteData> {
    const engine = await loadEngine(engineRoot);
    const content = loadContent(contentDir);
    const corpus = JSON.parse(readFileSync(join(REPO, 'docs/corpus-summary.json'), 'utf8')) as CorpusSummary;
    if (corpus.schemaVersion !== 1) throw new SiteDataError('docs/corpus-summary.json has an unknown schemaVersion');

    const date = new Date().toISOString().slice(0, 10);
    const history = ruleHistory(engineRoot);
    const releaseDate = history.latest?.date || date;
    const active = engine.rules.map((r) => r.id);
    const removed = checkRemoved(content.removed, history, active, engineRoot);
    // Ids a prerelease printed a link for and this engine lacks get placeholder pages (spec Part B).
    const prerelease = buildUpcoming(prereleaseIds(engineRoot), history, active, removed);

    // Content dates come from the repo the content is read from, not the engine root.
    const rules = buildRules(engine, content, corpus, history, releaseDate, REPO);
    // Mappings are checked against this repository's rules and then restricted to the
    // engine root's (preflight A5): a mapping to a rule added after the release is left out.
    const repoRuleIds = resolve(engineRoot) === REPO ? active : (await loadEngine(REPO)).rules.map((r) => r.id);
    // A mapping file whose slug is not in REVIEWED_FRAMEWORKS fails the build; only listed frameworks are published.
    const mappings = loadFrameworks(join(contentDir, 'frameworks'), new Set(repoRuleIds), new Set(content.vendors.map((v) => v.id)), REVIEWED_FRAMEWORKS);
    const frameworks = buildFrameworks(mappings, rules, FRAMEWORKS_PUBLISHED, REVIEWED_FRAMEWORKS);
    const vendors = buildVendors(engine, content, corpus, rules);
    const home = buildHome(engine, homeSample);
    const playground = buildSamples(engine, join(REPO, SAMPLES_DIR, 'samples.yaml'), join(REPO, SAMPLES_DIR));

    const commit = git(engineRoot, ['rev-parse', '--short=12', 'HEAD']);
    const exact = git(engineRoot, ['describe', '--tags', '--exact-match']);
    const build: SiteData['build'] = {
        version: engine.version,
        date,
        commit: commit.code === 0 && commit.out !== '' ? commit.out : 'unknown',
        releaseDate,
    };
    if (exact.code === 0 && /^cli-v/.test(exact.out)) build.tag = exact.out;

    return {
        schemaVersion: 1,
        build,
        corpus: {
            date: corpus.run.date,
            engineCommit: corpus.run.engineCommit,
            deviceFiles: corpus.totals.deviceFiles,
            sources: corpus.totals.sources,
            minFilesForRate: corpus.minFilesForRate,
        },
        vendors,
        rules,
        removed,
        prerelease,
        home,
        playground,
        frameworks,
    };
}

async function main(): Promise<void> {
    const { values } = parseArgs({
        options: {
            'engine-root': { type: 'string' },
            out: { type: 'string' },
            'home-sample': { type: 'string' },
        },
    });
    const engineRoot = resolve(values['engine-root'] || process.env['SENTRIFLOW_ENGINE_ROOT'] || REPO);
    const contentDir = resolve(process.env['SENTRIFLOW_CONTENT_DIR'] ?? join(REPO, 'packages/rules-default/content'));
    const out = resolve(values.out ?? join(REPO, 'packages/site/src/data/site-data.json'));
    const sample = resolve(values['home-sample'] ?? join(REPO, HOME_SAMPLE));

    const data = await buildSiteData(engineRoot, contentDir, sample);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, `${JSON.stringify(data)}\n`);
    const published = data.frameworks.filter((f) => f.published).length;
    console.log(
        `site-data: ${data.rules.length} rules, ${data.vendors.length} vendors, ${data.removed.length} removed, ${data.prerelease.length} prerelease, ${data.frameworks.length} frameworks (${published} published) -> ${out}`,
    );
}

if (import.meta.main) {
    main().catch((e: unknown) => {
        console.error(`site-data: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(1);
    });
}
