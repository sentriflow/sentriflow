// CLI sample output in the docs must be real: rows copied from `sentriflow --list-rules`
// and counts that match it. Fix counts with: bun scripts/rule-counts.ts --write (sample regions
// are marked rule-sample:start/end); paste real output for rows.

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { createCounter } from '../../scripts/rule-counts';

const ROOT = join(import.meta.dir, '..', '..');

function walk(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const p = join(dir, name);
        return statSync(p).isDirectory() ? walk(p) : [p];
    });
}

const files = [
    join(ROOT, 'README.md'),
    join(ROOT, 'packages', 'vscode', 'README.md'),
    ...walk(join(ROOT, 'packages', 'docs', 'content')).filter((f) => f.endsWith('.mdx')),
];

const listing = Bun.spawnSync(['bun', join(ROOT, 'packages', 'cli', 'index.ts'), '--no-config', '--list-rules'], {
    cwd: ROOT,
    stdout: 'pipe',
}).stdout
    .toString()
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trimEnd());
const realRows = new Set(listing);
const count = createCounter();

const ROW = /^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+\s+\S+\s+\S+\s+(error|warning|info)\s+\S/;

describe('CLI sample output in docs', () => {
    for (const file of files) {
        const lines = readFileSync(file, 'utf8').replace(/\r\n/g, '\n').split('\n');
        const rel = relative(ROOT, file);
        lines.forEach((text, i) => {
            const at = `${rel}:${i + 1}`;
            if (ROW.test(text)) {
                test(`${at} rule row is real`, () => {
                    expect(realRows.has(text.trimEnd())).toBe(true);
                });
            }
            const total = /^Total: (\d+) rules$/.exec(text);
            if (total) {
                test(`${at} total`, () => expect(Number(total[1])).toBe(count('total')));
            }
            const tree = /(sf-default|cisco-ios|juniper-junos) \((\d+) rules\)/.exec(text);
            if (tree?.[1]) {
                test(`${at} tree count for ${tree[1]}`, () =>
                    expect(Number(tree[2])).toBe(count(tree[1] === 'sf-default' ? 'total' : `vendor:${tree[1]}`)));
            }
        });
    }
});
