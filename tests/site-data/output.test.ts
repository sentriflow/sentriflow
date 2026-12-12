/**
 * The site data file: scripts/site-data.ts writes one JSON file and
 * the website reads nothing else.
 */
import { describe, it, expect, beforeAll } from 'bun:test';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import type { SiteData } from '../../packages/site/src/lib/types';
import { FRAMEWORKS_PUBLISHED, REVIEWED_FRAMEWORKS } from '../../packages/site/src/lib/flags.mjs';

const ROOT = resolve(import.meta.dir, '../..');
const SCRIPT = join(ROOT, 'scripts/site-data.ts');
const SAMPLE = join(ROOT, 'tests/fixtures/site/edge-rtr-01.cfg');

function run(args: string[]): { code: number; stderr: string } {
    const p = Bun.spawnSync([process.execPath, SCRIPT, ...args], { cwd: ROOT, stdout: 'pipe', stderr: 'pipe' });
    return { code: p.exitCode, stderr: p.stderr.toString() };
}

let dir: string;
let data: SiteData;

beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'site-data-'));
    const out = join(dir, 'site-data.json');
    const r = run(['--out', out]);
    if (r.code !== 0) throw new Error(`site-data.ts failed: ${r.stderr}`);
    data = JSON.parse(readFileSync(out, 'utf8')) as SiteData;
    return () => rmSync(dir, { recursive: true, force: true });
});

describe('site-data.ts output', () => {
    it('has schemaVersion 1 and one record per engine rule', () => {
        expect(data.schemaVersion).toBe(1);
        expect(data.rules.length).toBe(allRules.length);
    });

    it('takes the build version from the cli package', () => {
        const pkg = JSON.parse(readFileSync(join(ROOT, 'packages/cli/package.json'), 'utf8')) as { version: string };
        expect(data.build.version).toBe(pkg.version);
        expect(data.build.releaseDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        expect(data.build.commit).not.toBe('');
    });

    it('carries the corpus facts, including the minimum file count for a rate', () => {
        const summary = JSON.parse(readFileSync(join(ROOT, 'docs/corpus-summary.json'), 'utf8')) as {
            run: { date: string; engineCommit: string };
            totals: { deviceFiles: number; sources: number };
            minFilesForRate: number;
        };
        expect(data.corpus).toEqual({
            date: summary.run.date,
            engineCommit: summary.run.engineCommit,
            deviceFiles: summary.totals.deviceFiles,
            sources: summary.totals.sources,
            minFilesForRate: summary.minFilesForRate,
        });
    });

    it('carries the related controls, their publication status and each rule\'s refs', () => {
        expect(data.frameworks.map((f) => f.slug)).toEqual(['nist-csf', 'pci-dss', 'cis']);
        // At least five related rules each, so the flag alone decides whether they are published (preflight A7).
        for (const f of data.frameworks) {
            expect(f.ruleCount).toBeGreaterThanOrEqual(5);
            expect({ slug: f.slug, published: f.published }).toEqual({ slug: f.slug, published: FRAMEWORKS_PUBLISHED && REVIEWED_FRAMEWORKS.includes(f.slug) && f.ruleCount >= 5 });
            const refs = data.rules.flatMap((r) => r.frameworks.filter((x) => x.framework === f.slug));
            expect({ slug: f.slug, refs: refs.length }).toEqual({ slug: f.slug, refs: f.controls.reduce((n, c) => n + c.rules.length, 0) });
        }
        const r = data.rules.find((x) => x.id === 'NET-MGMT-001');
        expect(r?.frameworks.some((x) => x.framework === 'nist-csf' && x.controlId === 'PR.DS-02')).toBe(true);
        expect(r?.frameworks).toContainEqual(expect.objectContaining({
            framework: 'cis', version: 'v2.2.2', controlId: '1.2.2', level: 1,
        }));
        const fgt = data.rules.find((x) => x.id === 'FGT-HARD-006');
        expect(fgt?.frameworks.some((x) => x.framework === 'pci-dss' && x.controlId === '8.3.2')).toBe(true);
    });

    it('lists the removed rules, including those for all platforms', () => {
        expect(data.removed.length).toBeGreaterThan(0);
        expect(data.removed.some((r) => r.vendor === 'common')).toBe(true);
    });

    it('lists prerelease-only ids apart from the rules and the removed rules', () => {
        expect(Array.isArray(data.prerelease)).toBe(true);
        const pages = new Set([...data.rules.map((r) => r.id), ...data.removed.map((r) => r.id)]);
        expect(data.prerelease.filter((p) => pages.has(p.id)).map((p) => p.id)).toEqual([]);
        expect(new Set(data.prerelease.map((p) => p.id)).size).toBe(data.prerelease.length);
    });

    it('home findings equal the CLI -f json output for the sample', () => {
        const p = Bun.spawnSync([process.execPath, 'packages/cli/index.ts', '-f', 'json', '--no-config', SAMPLE], {
            cwd: ROOT,
            env: { ...process.env, NO_COLOR: '1' },
            stdout: 'pipe',
        });
        const cli = (JSON.parse(p.stdout.toString()) as { results: { passed: boolean; ruleId: string; level: string; loc?: { startLine: number } }[] }).results
            .filter((r) => !r.passed)
            .map((r) => `${r.ruleId}|${r.level}|${r.loc ? r.loc.startLine + 1 : 0}`);
        expect(data.home.findings.map((f) => `${f.ruleId}|${f.level}|${f.line}`)).toEqual(cli);
        expect(data.home.findings.some((f) => f.level === 'error')).toBe(true);
        expect(data.home.vendorId).toBe('cisco-ios');
    });

    it('exits non-zero when the home sample yields no error', () => {
        const clean = join(dir, 'clean.cfg');
        // "no ip source-route": without it NET-SVC-002 can report the IOS default.
        writeFileSync(clean, 'hostname clean-rtr\nno ip source-route\n!\nend\n');
        const r = run(['--out', join(dir, 'never.json'), '--home-sample', clean]);
        expect(r.code).not.toBe(0);
        expect(r.stderr).toContain('no longer produces an error finding');
    });
});
