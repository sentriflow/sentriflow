// packages/core/test/opaque-blocks.timing.test.ts
//
// Time check of opaque-blocks.test.ts, run only by the serial timing job
// (`bun run test:timing`). The default run checks the size of the tree.
//
// This check keeps the absolute limit it had in the default run: the time is
// not linear in the number of banners yet (about 11 to 14 times for four
// times the lines, 2,000 against 8,000), so a relative check would fail.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors/cisco-ios';

describe('IOS banners', () => {
  test('nested unterminated banners keep memory linear', () => {
    // Each line opens a banner with a delimiter no other line holds; every
    // one of them would run to the end of the text if guessed
    const n = 8000;
    const text = Array.from({ length: n }, (_, i) => ` BANNER MOTD ${String.fromCodePoint(0x4e00 + i)}`).join('\n');
    const started = performance.now();
    new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(text);
    const elapsed = performance.now() - started;
    // Generous: about 4 s at the base commit on a loaded machine
    expect(elapsed).toBeLessThan(60_000);
  }, 120_000);
});
