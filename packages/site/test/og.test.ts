/** The share-image renderer on its own (site design 6.5); the built images are checked in site.test.ts. */
import { describe, expect, test } from 'bun:test';
import { renderShareImage } from '../src/lib/og';

const card = { eyebrow: 'CISCO-SEC-001', title: 'Secrets stored in plain text or as type 7', footer: 'error · Cisco IOS / IOS-XE' };

function size(png: Uint8Array): [number, number] {
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  return [view.getUint32(16), view.getUint32(20)];
}

describe('renderShareImage', () => {
  test('is a 1200 x 630 PNG', async () => {
    const png = await renderShareImage(card);
    expect([...png.subarray(0, 8)]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    expect(size(png)).toEqual([1200, 630]);
  });

  test('gives the same bytes for the same card', async () => {
    const [a, b] = await Promise.all([renderShareImage(card), renderShareImage({ ...card })]);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(true);
  });

  test('a very long title and footer still render at 1200 x 630 (clamped, not overflowing)', async () => {
    const long = 'Configure a very long remediation sentence that goes on and on '.repeat(12);
    const png = await renderShareImage({ eyebrow: 'X'.repeat(80), title: long, footer: long });
    expect(size(png)).toEqual([1200, 630]);
  });

  test('text outside the Latin range does not throw', async () => {
    const png = await renderShareImage({ eyebrow: 'Platform', title: 'Ménage à trois: Ångström', footer: 'Tier 1 · 5 rules' });
    expect(size(png)).toEqual([1200, 630]);
  });
});
