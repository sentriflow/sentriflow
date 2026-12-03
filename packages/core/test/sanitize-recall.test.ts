// Recall of the config sanitiser (gecko#60, design D10): one planted configuration per platform holds
// a value for every cell of that platform's D8 row and for every D3 rule; none of them may be left
// in the output. Every planted value is invented. A value is never removed from `planted.json` to
// make this test pass: the sanitiser is fixed instead.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { VALID_VENDOR_IDS, detectVendorWithConfidence, sanitizeConfig } from '../src/index';
import type { SanitizeCategory } from '../src/index';

interface Planted {
  /** The platform, when the file is a second one for it (PAN-OS XML); otherwise the entry's name is the vendor id. */
  vendor?: string;
  /**
   * `category` is what the value is when free text is kept; `text` values are free text, kept by
   * `keepText` unless `always` is set: text that its statement names as a person's or a place's
   * (a street address, a telephone number) is replaced in both modes.
   */
  values: Array<{ value: string; category: SanitizeCategory; always?: true }>;
  /** Values that must stay: a private address, `pool.ntp.org`, `public`, a default account, an AS number, an interface name. */
  kept: string[];
}

const dir = join(import.meta.dir, 'fixtures', 'sanitize', 'planted');
const fixture = (name: string): string => readFileSync(join(dir, name), 'utf8');
const planted = JSON.parse(fixture('planted.json')) as Record<string, Planted>;

describe('sanitiser recall on planted values', () => {
  for (const name of Object.keys(planted)) {
    const entry = planted[name];
    if (!entry) continue;
    const vendor = entry.vendor ?? name;
    test(`${name}: every planted value is replaced, kept values stay`, () => {
      const input = fixture(`${name}.txt`);
      for (const p of entry.values) expect(input).toContain(p.value); // the fixture really holds it
      for (const k of entry.kept) expect(input).toContain(k);
      const detected = detectVendorWithConfidence(input);
      expect({ id: detected.vendor?.id, confidence: detected.confidence }).toEqual({ id: vendor, confidence: 'high' });
      const r = sanitizeConfig(input);
      expect(r.report.vendor?.id).toBe(vendor);
      for (const p of entry.values) expect({ value: p.value, leaked: r.text.includes(p.value) }).toEqual({ value: p.value, leaked: false });
      for (const k of entry.kept) expect(r.text).toContain(k);
      // with free text kept, everything that is not free text is still replaced, each as what it is
      const kept = sanitizeConfig(input, { keepText: true });
      for (const p of entry.values) {
        if (p.category !== 'text' || p.always === true) expect({ value: p.value, leakedWithKeepText: kept.text.includes(p.value) }).toEqual({ value: p.value, leakedWithKeepText: false });
      }
      for (const k of entry.kept) expect(kept.text).toContain(k);
      for (const c of new Set(entry.values.map((p) => p.category))) {
        const counts = (c === 'text' ? r : kept).report.counts[c];
        expect({ category: c, replaced: counts.values > 0 }).toEqual({ category: c, replaced: true });
      }
      // a second run changes nothing (D2.3)
      const again = sanitizeConfig(r.text);
      expect(again.text).toBe(r.text);
      expect(again.spans).toEqual([]);
    });
  }

  test('every supported vendor has a planted file', () => {
    const vendors = [...new Set(Object.entries(planted).map(([name, entry]) => entry.vendor ?? name))];
    expect(vendors.sort()).toEqual(VALID_VENDOR_IDS.filter((id) => id !== 'common').sort()); // 16 ids
  });

  test('planted values are unique within a file and none is a kept value', () => {
    for (const [vendor, entry] of Object.entries(planted)) {
      expect({ vendor, kept: entry.kept.length >= 5 }).toEqual({ vendor, kept: true });
      const values = entry.values.map((p) => p.value);
      expect({ vendor, unique: new Set(values).size }).toEqual({ vendor, unique: values.length });
      for (const k of entry.kept) expect({ vendor, kept: k, planted: values.includes(k) }).toEqual({ vendor, kept: k, planted: false });
    }
  });
});
