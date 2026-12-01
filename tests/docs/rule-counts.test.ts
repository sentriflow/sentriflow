// Rule counts in the README and docs must match `sentriflow --list-rules`
// (decision 0002 point 6). Fix a failure with: bun scripts/rule-counts.ts --write

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { COUNTED_FILES, checkCounts, findMarkers, replaceMarkers } from '../../scripts/rule-counts';

const ROOT = join(import.meta.dir, '..', '..');

describe('rule-count markers', () => {
    test('finds Markdown and MDX markers', () => {
        const text = 'a <!-- rule-count:total -->12<!-- /rule-count --> b\n**{/* rule-count:vendor:vyos */}3{/* /rule-count */}**';
        expect(findMarkers(text)).toEqual([
            { key: 'total', value: 12, line: 1 },
            { key: 'vendor:vyos', value: 3, line: 2 },
        ]);
        expect(replaceMarkers(text, (k) => (k === 'total' ? 99 : 7))).toBe(
            'a <!-- rule-count:total -->99<!-- /rule-count --> b\n**{/* rule-count:vendor:vyos */}7{/* /rule-count */}**'
        );
    });

    test('every counted file has at least one marker', () => {
        for (const file of COUNTED_FILES) {
            expect({ file, markers: findMarkers(readFileSync(join(ROOT, file), 'utf8')).length > 0 }).toEqual({
                file,
                markers: true,
            });
        }
    });
});

describe('rule counts match --list-rules', () => {
    test('no drift', () => {
        expect(checkCounts()).toEqual([]);
    }, 60_000);
});
