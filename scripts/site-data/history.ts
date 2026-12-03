// Release history for the website's rule pages (gecko#60): which release first
// shipped each rule id and which ids have ever shipped, read from the
// `cli-vX.Y.Z` git tags. A repo without tags gives an empty history.

export interface ReleaseTag {
    tag: string;
    version: string;
}

export interface RuleHistory {
    firstRelease: Map<string, string>;
    released: Set<string>;
    latest?: { tag: string; version: string; date: string };
}

const FINAL_TAG = /^cli-v(\d+\.\d+\.\d+)$/;
const ID_PATTERN = `id: '[A-Z0-9-]+'|"id": "[A-Z0-9-]+"`;
const ID_VALUE = /([A-Z0-9-]+)['"]$/;

function git(repo: string, args: string[]): { code: number; out: string } {
    const r = Bun.spawnSync(['git', '-C', repo, ...args], { stdout: 'pipe', stderr: 'pipe' });
    return { code: r.exitCode, out: r.stdout.toString() };
}

/** Final (non-prerelease) `cli-v*` tags, ascending by semver. */
export function releaseTags(repo: string): ReleaseTag[] {
    const { code, out } = git(repo, ['tag', '--list', 'cli-v*']);
    if (code !== 0) return [];
    const tags: ReleaseTag[] = [];
    for (const tag of out.split('\n')) {
        const version = FINAL_TAG.exec(tag.trim())?.[1];
        if (version) tags.push({ tag: tag.trim(), version });
    }
    return tags.sort((a, b) => Bun.semver.order(a.version, b.version));
}

/** Rule ids present in the rules source at a tag. `git grep` exits 1 when nothing matches. */
function idsAt(repo: string, tag: string): Set<string> {
    const { out } = git(repo, ['grep', '-h', '-o', '-E', ID_PATTERN, tag, '--', 'packages/rules-default/src']);
    const ids = new Set<string>();
    for (const line of out.split('\n')) {
        const id = ID_VALUE.exec(line.trim())?.[1];
        if (id) ids.add(id);
    }
    return ids;
}

export function ruleHistory(repo: string): RuleHistory {
    const firstRelease = new Map<string, string>();
    const released = new Set<string>();
    const tags = releaseTags(repo);
    for (const { tag, version } of tags) {
        for (const id of idsAt(repo, tag)) {
            released.add(id);
            if (!firstRelease.has(id)) firstRelease.set(id, version);
        }
    }
    const last = tags[tags.length - 1];
    if (!last) return { firstRelease, released };
    const date = git(repo, ['log', '-1', '--format=%cs', last.tag]).out.trim();
    return { firstRelease, released, latest: { ...last, date } };
}

/**
 * Versions a removed-rules.yaml `removedIn` may name: every final release, and
 * the next one, which is the workspace CLI version without its prerelease
 * suffix (a rule removed on the way to 0.11.0 says 0.11.0 while the CLI is
 * 0.11.0-rc.1).
 */
export function removedInVersions(tags: ReleaseTag[], cliVersion: string): Set<string> {
    const versions = new Set(tags.map((t) => t.version));
    const next = /^(\d+\.\d+\.\d+)/.exec(cliVersion)?.[1];
    if (next !== undefined) versions.add(next);
    return versions;
}

/**
 * Ids that shipped in a release and are not in `active`, sorted. The caller
 * passes the active ids (the engine root's rules): nothing here resolves the
 * engine, so a run from another directory cannot see a different rule set.
 */
export function removedIds(history: RuleHistory, active: Iterable<string>): string[] {
    const live = new Set(active);
    return [...history.released].filter((id) => !live.has(id)).sort();
}
