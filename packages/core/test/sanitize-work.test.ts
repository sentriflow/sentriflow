// packages/core/test/sanitize-work.test.ts
//
// How much the config sanitiser reads, counted and never timed. The words of a section's name are split
// once, not again for every line of the section.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src';
import { countBuiltinWork } from './helpers/work-counter';

const sanitise = (vendorId: string, text: string, keepText = false): { lines: string[]; work: number } => {
  const { result, work } = countBuiltinWork(() => sanitizeConfig(text, { vendorId, keepText }));
  return { lines: result.text.split('\n'), work };
};

describe('the name of a section', () => {
  /** `count` statements below one section whose name is `words` words long. */
  const section = (words: number, count: number): string =>
    [`ip access-list extended ${Array.from({ length: words }, (_, i) => `PART${i}`).join('-and-')}`, ...Array.from({ length: count }, (_, i) => ` permit tcp any any eq ${1000 + (i % 50)}`)].join('\n');

  test('a long name costs the lines below it little more than a short one', () => {
    const short = sanitise('cisco-ios', section(1, 1000));
    const long = sanitise('cisco-ios', section(30, 1000));
    expect(short.work).toBeGreaterThan(0);
    // what is left is reading the name for the words that mark a section (no splitting into words)
    expect(long.work, `work below a long name (${long.work}) over work below a short one (${short.work})`).toBeLessThanOrEqual(1.3 * short.work);
  });
});
