// Release history for the website's rule pages (gecko#60): which release first
// shipped each rule id and which ids have ever shipped, read from the
// `cli-vX.Y.Z` git tags. A repo without tags gives an empty history.
// Prerelease tags (`cli-vX.Y.Z-rc.N`) give the ids a prerelease printed a link
// for and the deployed engine lacks: they get placeholder pages.

import type { PrereleaseRule } from './types';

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
const PRERELEASE_TAG = /^cli-v(\d+\.\d+\.\d+-[0-9A-Za-z.-]+)$/;
const ID_PATTERN = `id: '[A-Z0-9-]+'|"id": "[A-Z0-9-]+"`;
const ID_VALUE = /([A-Z0-9-]+)['"]$/;

function git(repo: string, args: string[]): { code: number; out: string } {
    const r = Bun.spawnSync(['git', '-C', repo, ...args], { stdout: 'pipe', stderr: 'pipe' });
    return { code: r.exitCode, out: r.stdout.toString() };
}

/** `cli-v*` tags whose name matches `pattern` (group 1 is the version), ascending by semver. */
function cliTags(repo: string, pattern: RegExp): ReleaseTag[] {
    const { code, out } = git(repo, ['tag', '--list', 'cli-v*']);
    if (code !== 0) return [];
    const tags: ReleaseTag[] = [];
    for (const tag of out.split('\n')) {
        const version = pattern.exec(tag.trim())?.[1];
        if (version) tags.push({ tag: tag.trim(), version });
    }
    return tags.sort((a, b) => Bun.semver.order(a.version, b.version));
}

/** Final (non-prerelease) `cli-v*` tags, ascending by semver. */
export function releaseTags(repo: string): ReleaseTag[] {
    return cliTags(repo, FINAL_TAG);
}

/** Prerelease `cli-v*` tags (`cli-v0.12.0-rc.1`), ascending by semver. */
export function prereleaseTags(repo: string): ReleaseTag[] {
    return cliTags(repo, PRERELEASE_TAG);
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

type PrereleaseIds = Map<string, { tag: string; version: string; source: { path: string; line: number } }>;

/** `git grep -n -o` output line: `<tag>:<path>:<line>:<match>`, the tag prefix already removed. */
const GREP_HIT = /^(.+?):(\d+):(.*)$/;

/**
 * The first prerelease tag carrying each rule id, with the id's file and 1-based
 * line at that tag (the placeholder page's source link). Tags are read oldest
 * first and the first tag per id is kept (spec Part B).
 */
export function prereleaseIds(repo: string): PrereleaseIds {
    const ids: PrereleaseIds = new Map();
    for (const { tag, version } of prereleaseTags(repo)) {
        const { out } = git(repo, ['grep', '-n', '-o', '-E', ID_PATTERN, tag, '--', 'packages/rules-default/src']);
        for (const raw of out.split('\n')) {
            const line = raw.trim();
            if (!line.startsWith(`${tag}:`)) continue;
            const hit = GREP_HIT.exec(line.slice(tag.length + 1));
            const path = hit?.[1];
            const lineNo = hit?.[2];
            const id = hit?.[3] === undefined ? undefined : ID_VALUE.exec(hit[3])?.[1];
            if (path === undefined || lineNo === undefined || id === undefined || ids.has(id)) continue;
            ids.set(id, { tag, version, source: { path, line: Number(lineNo) } });
        }
    }
    return ids;
}

/**
 * Placeholder records for ids a prerelease carried that have no page of their
 * own: not active at the engine root, not removed, and never in a final
 * release. An id from a prerelease newer than the latest final release (or
 * when there is none) is `upcoming`, planned for that version without its
 * suffix; an older one is `withdrawn`. Sorted by id.
 */
export function buildUpcoming(pre: PrereleaseIds, history: RuleHistory, active: Iterable<string>, removed: ReadonlyArray<{ id: string }>): PrereleaseRule[] {
    const skip = new Set<string>([...active, ...removed.map((r) => r.id), ...history.released]);
    const out: PrereleaseRule[] = [];
    for (const [id, { tag, version, source }] of pre) {
        if (skip.has(id)) continue;
        const ahead = !history.latest || Bun.semver.order(version, history.latest.version) === 1;
        const arrivesIn = /^(\d+\.\d+\.\d+)/.exec(version)?.[1];
        if (ahead && arrivesIn !== undefined) {
            out.push({ id, status: 'upcoming', prerelease: version, tag, arrivesIn, source });
        } else {
            out.push({ id, status: 'withdrawn', prerelease: version, tag, source });
        }
    }
    return out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
