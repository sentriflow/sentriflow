/**
 * The deployed site is built from the latest release tag:
 * the site data script reads the engine from an explicit root, and the deploy
 * job picks that root with scripts/site-engine-root.sh (ruling M6: a tag that
 * predates the examples module falls back to the checkout, with a warning).
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { checkRemoved } from '../../scripts/site-data';
import { SiteDataError } from '../../scripts/site-data/engine';
import { removedIds } from '../../scripts/site-data/history';
import type { RuleHistory } from '../../scripts/site-data/history';
import type { SiteData } from '../../packages/site/src/lib/types';

const ROOT = resolve(import.meta.dir, '../..');
const SCRIPT = join(ROOT, 'scripts/site-data.ts');
const PICK = join(ROOT, 'scripts/site-engine-root.sh');
const EXAMPLES = 'packages/rules-default/examples/index.ts';
const SCAN = 'packages/core/src/scan.ts';
const WARNING = 'predates the site data inputs (packages/rules-default/examples, packages/core/src/scan.ts); building from the checked-out main until a release carries them';

/** The environment without an engine root, so a default run reads this repo. */
function baseEnv(extra: Record<string, string> = {}): Record<string, string> {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
        if (v !== undefined && k !== 'SENTRIFLOW_ENGINE_ROOT' && k !== 'SENTRIFLOW_CONTENT_DIR') env[k] = v;
    }
    return { ...env, ...extra };
}

function siteData(args: string[], cwd: string, env: Record<string, string> = {}): { code: number; stderr: string } {
    const p = Bun.spawnSync([process.execPath, SCRIPT, ...args], { cwd, env: baseEnv(env), stdout: 'pipe', stderr: 'pipe' });
    return { code: p.exitCode, stderr: p.stderr.toString() };
}

function read(file: string): SiteData {
    return JSON.parse(readFileSync(file, 'utf8')) as SiteData;
}

function withoutBuild(data: SiteData): Omit<SiteData, 'build'> {
    const { build: _build, ...rest } = data;
    return rest;
}

describe('removedIds', () => {
    it('lists the released ids missing from the active list it is given, sorted', () => {
        const history: RuleHistory = { firstRelease: new Map(), released: new Set(['C-1', 'A-1', 'B-1']) };
        expect(removedIds(history, ['A-1'])).toEqual(['B-1', 'C-1']);
        expect(removedIds(history, new Set(['A-1', 'B-1', 'C-1']))).toEqual([]);
    });
});

describe('checkRemoved', () => {
    const latest = { tag: 'cli-v1.0.0', version: '1.0.0', date: '2026-01-01' };
    const history: RuleHistory = { firstRelease: new Map(), released: new Set(['A-1', 'B-1', 'C-1']), latest };
    const ids = (list: { id: string }[]): string[] => list.map((r) => r.id);

    it('accepts the released ids missing from the active list, and returns them', () => {
        expect(ids(checkRemoved([{ id: 'C-1' }, { id: 'B-1' }], history, ['A-1'], '/engine'))).toEqual(['C-1', 'B-1']);
    });

    it('drops a listed id the engine root still has (a build from a tag before the removal), without an error', () => {
        // B-1 is listed (removed in a later release) but the engine root at this tag still ships it.
        expect(ids(checkRemoved([{ id: 'B-1' }, { id: 'C-1' }], history, ['A-1', 'B-1'], '/engine'))).toEqual(['C-1']);
    });

    it('names the released ids missing from the engine and from the list', () => {
        const err = (() => {
            try {
                checkRemoved([{ id: 'A-1' }, { id: 'B-1' }], history, ['A-1'], '/engine');
            } catch (e) {
                return e;
            }
            return undefined;
        })();
        expect(err).toBeInstanceOf(SiteDataError);
        expect((err as Error).message).toContain('not listed: C-1');
        expect((err as Error).message).not.toContain('A-1');
        expect((err as Error).message).toContain('/engine');
    });

    it('names a listed id that never shipped in a release and is not in the engine', () => {
        expect(() => checkRemoved([{ id: 'B-1' }, { id: 'C-1' }, { id: 'Z-9' }], history, ['A-1'], '/engine')).toThrow(/never released: Z-9/);
    });

    it('checks nothing without release tags (a shallow clone), but still drops active ids', () => {
        const none: RuleHistory = { firstRelease: new Map(), released: new Set() };
        expect(ids(checkRemoved([{ id: 'B-1' }, { id: 'A-1' }], none, ['A-1'], '/engine'))).toEqual(['B-1']);
    });
});

describe('site-data.ts --engine-root', () => {
    let dir: string;
    let copy: string;
    let viaRoot: SiteData;
    let viaDefault: SiteData;

    beforeAll(() => {
        dir = mkdtempSync(join(tmpdir(), 'engine-root-'));
        copy = join(dir, 'engine');
        const add = Bun.spawnSync(['git', '-C', ROOT, 'worktree', 'add', '--detach', copy, 'HEAD'], { stdout: 'pipe', stderr: 'pipe' });
        if (add.exitCode !== 0) throw new Error(`git worktree add: ${add.stderr.toString()}`);
        // Each workspace package links its siblings from its own node_modules (as the deploy job installs the tag).
        const install = Bun.spawnSync([process.execPath, 'install', '--frozen-lockfile'], { cwd: copy, stdout: 'pipe', stderr: 'pipe' });
        if (install.exitCode !== 0) throw new Error(`bun install: ${install.stderr.toString()}`);

        // Run from a directory outside both trees: nothing may resolve from the working directory.
        const elsewhere = join(dir, 'cwd');
        mkdirSync(elsewhere);
        const a = siteData(['--engine-root', copy, '--out', join(dir, 'root.json')], elsewhere);
        if (a.code !== 0) throw new Error(`--engine-root run failed: ${a.stderr}`);
        const b = siteData(['--out', join(dir, 'default.json')], ROOT);
        if (b.code !== 0) throw new Error(`default run failed: ${b.stderr}`);
        viaRoot = read(join(dir, 'root.json'));
        viaDefault = read(join(dir, 'default.json'));
    }, 180_000);

    afterAll(() => {
        Bun.spawnSync(['git', '-C', ROOT, 'worktree', 'remove', '--force', copy]);
        rmSync(dir, { recursive: true, force: true });
    }, 60_000);

    it('gives the same data as the default run, apart from build', () => {
        expect(withoutBuild(viaRoot)).toEqual(withoutBuild(viaDefault));
        expect(viaRoot.build.version).toBe(viaDefault.build.version);
    });

    it('gives the same removed list as the default run, checked against the engine root rules', () => {
        expect(viaRoot.removed.map((r) => r.id)).toEqual(viaDefault.removed.map((r) => r.id));
        expect(viaRoot.removed.length).toBeGreaterThan(0);
    });

    it('exits non-zero when removed-rules.yaml disagrees with the releases and the engine rules', () => {
        const content = join(dir, 'content');
        cpSync(join(ROOT, 'packages/rules-default/content'), content, { recursive: true });
        const yaml = join(content, 'removed-rules.yaml');
        const dropped = viaDefault.removed[0]?.id;
        if (dropped === undefined) throw new Error('no removed rule to drop');
        const kept = readFileSync(yaml, 'utf8').split(/(?=^- id: )/m).filter((part) => !part.startsWith(`- id: ${dropped}\n`));
        writeFileSync(yaml, kept.join(''));
        const r = siteData(['--engine-root', copy, '--out', join(dir, 'never.json')], ROOT, { SENTRIFLOW_CONTENT_DIR: content });
        expect(r.code).not.toBe(0);
        expect(r.stderr).toContain(dropped);
    });

    it('exits non-zero and names the file when the engine root has no examples module', () => {
        rmSync(join(copy, EXAMPLES));
        const r = siteData(['--engine-root', copy, '--out', join(dir, 'never.json')], ROOT);
        expect(r.code).not.toBe(0);
        expect(r.stderr).toContain(EXAMPLES);
    });
});

describe('scripts/site-engine-root.sh', () => {
    let dir: string;

    beforeAll(() => {
        dir = mkdtempSync(join(tmpdir(), 'engine-pick-'));
    });

    afterAll(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    function pick(tag: string, release: string, checkout: string): { code: number; stdout: string; output: string; summary: string } {
        const output = join(dir, `output-${Math.random().toString(36).slice(2)}`);
        const summary = join(dir, `summary-${Math.random().toString(36).slice(2)}`);
        writeFileSync(output, '');
        writeFileSync(summary, '');
        const p = Bun.spawnSync(['bash', PICK, tag, release, checkout], {
            env: { ...process.env, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary },
            stdout: 'pipe',
            stderr: 'pipe',
        });
        return { code: p.exitCode, stdout: p.stdout.toString(), output: readFileSync(output, 'utf8'), summary: readFileSync(summary, 'utf8') };
    }

    it('picks tag mode when the release tree has the examples module and the scan pipeline', () => {
        const release = join(dir, 'with-examples');
        mkdirSync(join(release, 'packages/rules-default/examples'), { recursive: true });
        mkdirSync(join(release, 'packages/core/src'), { recursive: true });
        writeFileSync(join(release, EXAMPLES), 'export {};\n');
        writeFileSync(join(release, SCAN), 'export {};\n');
        const r = pick('cli-v9.9.9', release, ROOT);
        expect(r.code).toBe(0);
        expect(r.output).toBe(`mode=tag\nroot=${release}\ntag=cli-v9.9.9\n`);
        expect(r.stdout).not.toContain('::warning::');
        expect(r.summary).toContain('tag mode');
        expect(r.summary).toContain('cli-v9.9.9');
    });

    it('falls back to the checkout, with the warning, when the release tree has no examples module', () => {
        const release = join(dir, 'without-examples');
        mkdirSync(join(release, 'packages/rules-default/src'), { recursive: true });
        const r = pick('cli-v0.10.0', release, ROOT);
        expect(r.code).toBe(0);
        expect(r.output).toBe(`mode=checkout\nroot=${ROOT}\ntag=cli-v0.10.0\n`);
        expect(r.stdout).toContain(`::warning::cli-v0.10.0 ${WARNING}\n`);
        expect(r.summary).toContain('checkout mode');
        expect(r.summary).toContain('cli-v0.10.0');
    });

    it('falls back to the checkout, with the warning, when the release tree has the examples module but no scan pipeline', () => {
        const release = join(dir, 'without-scan');
        mkdirSync(join(release, 'packages/rules-default/examples'), { recursive: true });
        writeFileSync(join(release, EXAMPLES), 'export {};\n');
        const r = pick('cli-v0.17.0', release, ROOT);
        expect(r.code).toBe(0);
        expect(r.output).toBe(`mode=checkout\nroot=${ROOT}\ntag=cli-v0.17.0\n`);
        expect(r.stdout).toContain(`::warning::cli-v0.17.0 ${WARNING}\n`);
        expect(r.summary).toContain(SCAN);
    });

    it('falls back to the checkout, with a warning, when there is no final tag', () => {
        const r = pick('', join(dir, 'absent'), ROOT);
        expect(r.code).toBe(0);
        expect(r.output).toBe(`mode=checkout\nroot=${ROOT}\ntag=\n`);
        expect(r.stdout).toContain('::warning::');
        expect(r.summary).toContain('checkout mode');
    });

    it('refuses the wrong number of arguments', () => {
        const p = Bun.spawnSync(['bash', PICK, 'cli-v1.0.0'], { stdout: 'pipe', stderr: 'pipe' });
        expect(p.exitCode).toBe(2);
        expect(p.stderr.toString()).toContain('usage');
    });
});
