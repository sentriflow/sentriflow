// Content fingerprints (gecko#60): guard the hand-written `checks` and `why`
// of a rule page against the engine moving under them.
//
//   bun scripts/site-data/fingerprints.ts           # check; exits 1 when stale
//   bun scripts/site-data/fingerprints.ts --write   # record the current hashes
//
// For every rule whose content file has `checks` or `why`, the fingerprint is
// the sha256 of the rule's `check` function source (whitespace removed, so a
// reformat does not count), the JSON rule definition for a JSON rule (their
// `check` is one shared function), and the findings of its failing example
// (line, level, message). Code in helpers the check calls is not hashed: a
// helper change shows only when it changes the example findings.

import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { JsonRule } from '@sentriflow/core';
import { loadContent } from './content';
import type { Content } from './content';
import { loadEngine } from './engine';
import type { Engine } from './types';

export const FINGERPRINTS_FILE = 'packages/rules-default/content/fingerprints.json';
const WRITE = 'bun scripts/site-data/fingerprints.ts --write';
const REPO = resolve(import.meta.dir, '../..');

/** Fingerprint per rule id whose content has `checks` or `why`, sorted by id. */
export function computeFingerprints(engine: Engine, content: Content): Record<string, string> {
    const jsonRules = new Map<string, JsonRule>();
    for (const file of engine.jsonRuleFiles) for (const r of file.rules as JsonRule[]) jsonRules.set(r.id, r);

    const out: Record<string, string> = {};
    for (const rule of [...engine.rules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
        const c = content.rules.get(rule.id);
        if (c?.checks === undefined && c?.why === undefined) continue;
        const example = engine.examples[rule.id];
        const findings = example
            ? engine
                  .runExample(rule, example.vendor, example.fail)
                  .filter((r) => !r.passed)
                  .map((r) => ({ line: r.loc ? r.loc.startLine + 1 : 0, level: r.level, message: r.message }))
            : [];
        const input = JSON.stringify({
            code: rule.check.toString().replace(/\s+/g, ''),
            json: jsonRules.get(rule.id) ?? null,
            findings,
        });
        out[rule.id] = new Bun.CryptoHasher('sha256').update(input).digest('hex');
    }
    return out;
}

/** One message per difference between the committed and the current fingerprints; empty when they agree. */
export function compareFingerprints(committed: Record<string, string>, current: Record<string, string>): string[] {
    const problems: string[] = [];
    for (const [id, hash] of Object.entries(current)) {
        const was = committed[id];
        if (was === undefined) problems.push(`content for ${id} has no fingerprint (${WRITE})`);
        else if (was !== hash) problems.push(`content for ${id} may be stale: re-read checks/why against the code, then update the fingerprint (${WRITE})`);
    }
    for (const id of Object.keys(committed)) {
        if (!(id in current)) problems.push(`fingerprint for ${id} has no rule with checks or why: remove it (${WRITE})`);
    }
    return problems;
}

async function main(): Promise<void> {
    const { values } = parseArgs({ options: { write: { type: 'boolean' } } });
    const engine = await loadEngine(REPO);
    const content = loadContent(join(REPO, 'packages/rules-default/content'));
    const current = computeFingerprints(engine, content);
    const file = join(REPO, FINGERPRINTS_FILE);
    if (values.write) {
        writeFileSync(file, `${JSON.stringify(current, null, 2)}\n`);
        console.log(`fingerprints: ${Object.keys(current).length} rules -> ${FINGERPRINTS_FILE}`);
        return;
    }
    const committed = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
    const problems = compareFingerprints(committed, current);
    for (const p of problems) console.error(p);
    if (problems.length > 0) process.exit(1);
    console.log(`fingerprints: ${Object.keys(current).length} rules match`);
}

if (import.meta.main) {
    main().catch((e: unknown) => {
        console.error(`fingerprints: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(1);
    });
}
