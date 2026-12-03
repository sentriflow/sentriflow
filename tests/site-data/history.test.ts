/**
 * Release history from git tags (gecko#60): which release first shipped each
 * rule id, and which ids have ever shipped.
 */
import { describe, it, expect } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { releaseTags, ruleHistory } from '../../scripts/site-data/history';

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
    });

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
    });

    it('reads JSON-style ids', () => {
        withRepo((repo) => {
            writeFileSync(join(repo, 'packages/rules-default/src/r.json'), '{ "id": "JSON-X-001" }\n');
            release(repo, 'cli-v0.1.0', ['A-1']);
            expect(ruleHistory(repo).released.has('JSON-X-001')).toBe(true);
        });
    });

    it('gives empty history for a repo with no tags', () => {
        withRepo((repo) => {
            const h = ruleHistory(repo);
            expect(releaseTags(repo)).toEqual([]);
            expect(h.firstRelease.size).toBe(0);
            expect(h.released.size).toBe(0);
            expect(h.latest).toBeUndefined();
        });
    });
});
