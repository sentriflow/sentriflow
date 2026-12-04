/**
 * Release history from git tags: which release first shipped each
 * rule id, and which ids have ever shipped.
 */
import { describe, it, expect } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildUpcoming, prereleaseIds, prereleaseTags, releaseTags, ruleHistory } from '../../scripts/site-data/history';

function git(repo: string, ...args: string[]): void {
    const r = Bun.spawnSync(['git', '-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args]);
    if (r.exitCode !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr.toString()}`);
}

function release(repo: string, tag: string, ids: string[]): void {
    writeFileSync(join(repo, 'packages/rules-default/src/a.ts'), ids.map((id) => `export const r = { id: '${id}' };\n`).join(''));
    git(repo, 'add', '-A');
    git(repo, 'commit', '--allow-empty', '-m', tag);
    git(repo, 'tag', tag);
}

function withRepo(run: (repo: string) => void): void {
    const repo = mkdtempSync(join(tmpdir(), 'history-'));
    try {
        git(repo, 'init', '-q');
        mkdirSync(join(repo, 'packages/rules-default/src'), { recursive: true });
        run(repo);
    } finally {
        rmSync(repo, { recursive: true, force: true });
    }
}

describe('release history', () => {
    it('lists final cli tags in ascending semver order and skips prereleases', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.3.0', ['B-1']);
            release(repo, 'cli-v0.2.0-rc.1', ['A-1', 'B-1']);
            release(repo, 'cli-v0.10.0', ['B-1']);
            release(repo, 'cli-v0.2.0', ['A-1', 'B-1']);
            expect(releaseTags(repo).map((t) => t.version)).toEqual(['0.2.0', '0.3.0', '0.10.0']);
        });
    }, 30_000);

    it('records the first release of each id and every id ever shipped', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A-1']);
            release(repo, 'cli-v0.2.0-rc.1', ['A-1', 'B-1']);
            release(repo, 'cli-v0.2.0', ['A-1', 'B-1']);
            release(repo, 'cli-v0.3.0', ['B-1']);
            const h = ruleHistory(repo);
            expect(h.firstRelease.get('A-1')).toBe('0.1.0');
            expect(h.firstRelease.get('B-1')).toBe('0.2.0');
            expect([...h.released].sort()).toEqual(['A-1', 'B-1']);
            expect(h.latest?.tag).toBe('cli-v0.3.0');
            expect(h.latest?.version).toBe('0.3.0');
            expect(h.latest?.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        });
    }, 30_000);

    it('reads JSON-style ids', () => {
        withRepo((repo) => {
            writeFileSync(join(repo, 'packages/rules-default/src/r.json'), '{ "id": "JSON-X-001" }\n');
            release(repo, 'cli-v0.1.0', ['A-1']);
            expect(ruleHistory(repo).released.has('JSON-X-001')).toBe(true);
        });
    }, 30_000);

    it('gives empty history for a repo with no tags', () => {
        withRepo((repo) => {
            const h = ruleHistory(repo);
            expect(releaseTags(repo)).toEqual([]);
            expect(h.firstRelease.size).toBe(0);
            expect(h.released.size).toBe(0);
            expect(h.latest).toBeUndefined();
        });
    }, 30_000);
});

describe('prerelease ids (placeholder pages)', () => {
    it('lists prerelease cli tags in ascending semver order and skips final and other tags', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.2', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A']);
            release(repo, 'cli-v0.2.0', ['A']);
            release(repo, 'core-v0.3.0-rc.1', ['A']);
            expect(prereleaseTags(repo).map((t) => t.tag)).toEqual(['cli-v0.2.0-rc.1', 'cli-v0.2.0-rc.2']);
            expect(prereleaseTags(repo).map((t) => t.version)).toEqual(['0.2.0-rc.1', '0.2.0-rc.2']);
        });
    }, 30_000);

    it('orders prerelease numbers numerically (rc.10 after rc.9)', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.2.0-rc.10', ['A']);
            release(repo, 'cli-v0.2.0-rc.9', ['A']);
            release(repo, 'cli-v0.1.0-beta.1', ['A']);
            expect(prereleaseTags(repo).map((t) => t.tag)).toEqual(['cli-v0.1.0-beta.1', 'cli-v0.2.0-rc.9', 'cli-v0.2.0-rc.10']);
        });
    }, 30_000);

    it('gives no prerelease tags for a repo with no tags', () => {
        withRepo((repo) => {
            expect(prereleaseTags(repo)).toEqual([]);
            expect(prereleaseIds(repo).size).toBe(0);
        });
    }, 30_000);

    it('keeps the first prerelease tag of each id, with its file and 1-based line at that tag', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A', 'B']);
            release(repo, 'cli-v0.2.0-rc.2', ['C', 'A', 'B']);
            const pre = prereleaseIds(repo);
            expect(pre.get('B')).toEqual({ tag: 'cli-v0.2.0-rc.1', version: '0.2.0-rc.1', source: { path: 'packages/rules-default/src/a.ts', line: 2 } });
            expect(pre.get('A')).toEqual({ tag: 'cli-v0.2.0-rc.1', version: '0.2.0-rc.1', source: { path: 'packages/rules-default/src/a.ts', line: 1 } });
            expect(pre.get('C')).toEqual({ tag: 'cli-v0.2.0-rc.2', version: '0.2.0-rc.2', source: { path: 'packages/rules-default/src/a.ts', line: 1 } });
            expect([...pre.keys()].sort()).toEqual(['A', 'B', 'C']);
        });
    }, 30_000);

    it('reads JSON-style ids at a prerelease tag', () => {
        withRepo((repo) => {
            writeFileSync(join(repo, 'packages/rules-default/src/r.json'), '{\n  "rules": [\n    { "id": "JSON-X-001" }\n  ]\n}\n');
            release(repo, 'cli-v0.1.0-rc.1', ['A']);
            expect(prereleaseIds(repo).get('JSON-X-001')).toEqual({
                tag: 'cli-v0.1.0-rc.1',
                version: '0.1.0-rc.1',
                source: { path: 'packages/rules-default/src/r.json', line: 3 },
            });
        });
    }, 30_000);

    it('rc ids not yet in a final release are upcoming, planned for the version without its suffix', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A', 'B']);
            release(repo, 'cli-v0.2.0-rc.2', ['A', 'B', 'C']);
            const upcoming = buildUpcoming(prereleaseIds(repo), ruleHistory(repo), ['A'], []);
            expect(upcoming).toEqual([
                { id: 'B', status: 'upcoming', prerelease: '0.2.0-rc.1', tag: 'cli-v0.2.0-rc.1', arrivesIn: '0.2.0', source: { path: 'packages/rules-default/src/a.ts', line: 2 } },
                { id: 'C', status: 'upcoming', prerelease: '0.2.0-rc.2', tag: 'cli-v0.2.0-rc.2', arrivesIn: '0.2.0', source: { path: 'packages/rules-default/src/a.ts', line: 3 } },
            ]);
        });
    }, 30_000);

    it('an rc id the final release dropped is withdrawn; an id that reached the final is absent', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A', 'B']);
            release(repo, 'cli-v0.2.0-rc.2', ['A', 'B', 'C']);
            release(repo, 'cli-v0.2.0', ['A', 'B']);
            const upcoming = buildUpcoming(prereleaseIds(repo), ruleHistory(repo), ['A', 'B'], []);
            expect(upcoming).toEqual([
                { id: 'C', status: 'withdrawn', prerelease: '0.2.0-rc.2', tag: 'cli-v0.2.0-rc.2', source: { path: 'packages/rules-default/src/a.ts', line: 3 } },
            ]);
            expect('arrivesIn' in (upcoming[0] ?? {})).toBe(false);
        });
    }, 30_000);

    it('an rc id that shipped in a final release and was later removed is absent (its page is the removed page)', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A', 'B']);
            release(repo, 'cli-v0.2.0', ['A', 'B']);
            release(repo, 'cli-v0.3.0', ['A']);
            expect(buildUpcoming(prereleaseIds(repo), ruleHistory(repo), ['A'], [])).toEqual([]);
        });
    }, 30_000);

    it('an id listed in removed is absent, and an active id is absent', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0', ['A']);
            release(repo, 'cli-v0.2.0-rc.1', ['A', 'B', 'C', 'D']);
            const upcoming = buildUpcoming(prereleaseIds(repo), ruleHistory(repo), ['A', 'D'], [{ id: 'C' }]);
            expect(upcoming.map((u) => u.id)).toEqual(['B']);
        });
    }, 30_000);

    it('is upcoming when there is no final tag, and for an rc newer than the latest final', () => {
        withRepo((repo) => {
            release(repo, 'cli-v0.1.0-rc.1', ['A']);
            expect(buildUpcoming(prereleaseIds(repo), ruleHistory(repo), [], [])).toEqual([
                { id: 'A', status: 'upcoming', prerelease: '0.1.0-rc.1', tag: 'cli-v0.1.0-rc.1', arrivesIn: '0.1.0', source: { path: 'packages/rules-default/src/a.ts', line: 1 } },
            ]);
            release(repo, 'cli-v0.1.0', ['B']);
            release(repo, 'cli-v0.10.0-beta.2', ['B', 'Z', 'E']);
            const after = buildUpcoming(prereleaseIds(repo), ruleHistory(repo), ['B'], []);
            // A was only in 0.1.0-rc.1, which 0.1.0 (the latest final) did not ship: withdrawn. E and Z, sorted by id, arrive in 0.10.0.
            expect(after.map((u) => [u.id, u.status, u.arrivesIn])).toEqual([
                ['A', 'withdrawn', undefined],
                ['E', 'upcoming', '0.10.0'],
                ['Z', 'upcoming', '0.10.0'],
            ]);
        });
    }, 30_000);
});
