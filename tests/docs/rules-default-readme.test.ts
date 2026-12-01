// packages/rules-default/README.md: the rule table is generated from --list-rules
// and the usage code must run against the real packages.

import { describe, expect, test } from 'bun:test';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkTable } from '../../scripts/rule-table';

const ROOT = join(import.meta.dir, '..', '..');
const README = readFileSync(join(ROOT, 'packages', 'rules-default', 'README.md'), 'utf8').replace(/\r\n/g, '\n');

describe('rules-default README', () => {
    test('rule table matches --list-rules (fix: bun scripts/rule-table.ts --write)', () => {
        expect(checkTable()).toBe(true);
    }, 60_000);

    test('typescript snippets run against the real packages', async () => {
        const snippets = [...README.matchAll(/```typescript\n([\s\S]*?)```/g)].map((m) => m[1] ?? '');
        expect(snippets.length).toBeGreaterThan(0);
        const dir = mkdtempSync(join(tmpdir(), 'rules-default-readme-'));
        try {
            for (const [i, code] of snippets.entries()) {
                const rewritten = code
                    .replace(/'@sentriflow\/core'/g, JSON.stringify(join(ROOT, 'packages/core/src/index.ts')))
                    .replace(/'@sentriflow\/rules-default'/g, JSON.stringify(join(ROOT, 'packages/rules-default/src/index.ts')));
                const file = join(dir, `snippet-${i}.ts`);
                writeFileSync(file, rewritten);
                const mod: unknown = await import(file);
                expect(mod).toBeDefined();
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    }, 60_000);
});
