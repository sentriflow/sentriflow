// Rule counts in the README and docs must match `sentriflow --list-rules`
// (decision 0002 point 6). Fix a failure with: bun scripts/rule-counts.ts --write

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { COUNTED_FILES, SAMPLE_FILES, checkCounts, findMarkers, replaceMarkers, replaceSamples } from '../../scripts/rule-counts';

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

describe('sample markers', () => {
    const count = (k: string) => (k === 'total' ? 99 : 7);

    test('rewrites counts only inside sample regions (Markdown and MDX)', () => {
        const md =
            'Total: 1 rules\n<!-- rule-sample:start -->\n```\n├── sf-default (1 rules)\n│   └── cisco-ios (2 rules)\nTotal: 3 rules\n```\n<!-- rule-sample:end -->\nsf-default (5 rules)';
        expect(replaceSamples(md, count)).toBe(
            'Total: 1 rules\n<!-- rule-sample:start -->\n```\n├── sf-default (99 rules)\n│   └── cisco-ios (7 rules)\nTotal: 99 rules\n```\n<!-- rule-sample:end -->\nsf-default (5 rules)'
        );
        const mdx = '{/* rule-sample:start */}\r\nTotal: 3 rules\r\n{/* rule-sample:end */}';
        expect(replaceSamples(mdx, count)).toBe('{/* rule-sample:start */}\r\nTotal: 99 rules\r\n{/* rule-sample:end */}');
    });

    test('rewrites the Built-in rules line of a version sample', () => {
        const text = '<!-- rule-sample:start -->\n```\nBuilt-in rules    12\n```\n<!-- rule-sample:end -->';
        expect(replaceSamples(text, () => 99)).toBe(
            '<!-- rule-sample:start -->\n```\nBuilt-in rules    99\n```\n<!-- rule-sample:end -->'
        );
    });

    test('every sample file has a sample region', () => {
        for (const file of SAMPLE_FILES) {
            const text = readFileSync(join(ROOT, file), 'utf8');
            expect({ file, region: /rule-sample:start/.test(text) && /rule-sample:end/.test(text) }).toEqual({
                file,
                region: true,
            });
        }
    });
});

describe('rule counts match --list-rules', () => {
    test('no drift', () => {
        expect(checkCounts()).toEqual([]);
    }, 60_000);
});
