/**
 * Share images (site design 6.5): 1200 x 630 PNG, one per page, built with
 * satori (text to SVG) and resvg (SVG to PNG). Fonts are read from the
 * @fontsource packages when the site is built and are never copied to dist/.
 *
 * Output is deterministic: the same card gives the same bytes.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { Resvg } from '@resvg/resvg-js';
import satori, { type Font } from 'satori';
import { CARD_DOMAIN, type Card } from './og-cards';

export const IMAGE_WIDTH = 1200;
export const IMAGE_HEIGHT = 630;

const BACKGROUND = '#0a0a0a';
const ACCENT = '#22d3ee';
const TEXT = '#ffffff';
const MUTED = '#a1a1aa';

let fonts: Font[] | undefined;

/** Reads a font file from an installed @fontsource package. Node resolves it from the site, wherever the package is hoisted. */
function fontFile(pkg: string, file: string): Buffer {
  const require = createRequire(join(process.cwd(), 'package.json'));
  return readFileSync(join(dirname(require.resolve(`${pkg}/package.json`)), 'files', file));
}

function loadFonts(): Font[] {
  // The latin-ext files sit beside the latin ones under the same family: satori picks the file that has the glyph.
  fonts ??= [
    { name: 'Inter', weight: 400, style: 'normal', data: fontFile('@fontsource/inter', 'inter-latin-400-normal.woff') },
    { name: 'Inter', weight: 400, style: 'normal', data: fontFile('@fontsource/inter', 'inter-latin-ext-400-normal.woff') },
    { name: 'Inter', weight: 700, style: 'normal', data: fontFile('@fontsource/inter', 'inter-latin-700-normal.woff') },
    { name: 'Inter', weight: 700, style: 'normal', data: fontFile('@fontsource/inter', 'inter-latin-ext-700-normal.woff') },
    { name: 'JetBrains Mono', weight: 500, style: 'normal', data: fontFile('@fontsource/jetbrains-mono', 'jetbrains-mono-latin-500-normal.woff') },
  ];
  return fonts;
}

type Node = { type: string; props: Record<string, unknown> };
const h = (type: string, props: Record<string, unknown>, ...children: unknown[]): Node => ({
  type,
  props: { ...props, children: children.length === 1 ? children[0] : children },
});

/** The site's mark (public/favicon.svg), in the card's accent colour. */
const mark = h(
  'svg',
  { width: 48, height: 48, viewBox: '0 0 24 24', fill: 'none', stroke: ACCENT, strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round' },
  h('path', { d: 'M12 2L2 7l10 5 10-5-10-5z' }),
  h('path', { d: 'M2 17l10 5 10-5' }),
  h('path', { d: 'M2 12l10 5 10-5' }),
);

function layout(card: Card): Node {
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', justifyContent: 'space-between', width: IMAGE_WIDTH, height: IMAGE_HEIGHT, boxSizing: 'border-box', padding: 72, background: BACKGROUND, color: TEXT, fontFamily: 'Inter' } },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'center' } },
      mark,
      h('div', { style: { marginLeft: 16, fontSize: 36, fontWeight: 700 } }, 'SentriFlow'),
    ),
    h(
      'div',
      { style: { display: 'flex', flexDirection: 'column' } },
      h('div', { style: { display: 'flex', fontFamily: 'JetBrains Mono', fontWeight: 500, fontSize: 36, color: ACCENT, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, card.eyebrow),
      h('div', { style: { display: 'block', marginTop: 20, fontSize: 64, fontWeight: 700, lineHeight: 1.12, letterSpacing: -1, lineClamp: 3 } }, card.title),
    ),
    h(
      'div',
      { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 32, color: MUTED } },
      h('div', { style: { display: 'block', flex: 1, minWidth: 0, marginRight: 32, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, card.footer ?? ''),
      h('div', { style: { display: 'flex' } }, CARD_DOMAIN),
    ),
  );
}

/** Renders one card to PNG bytes. */
export async function renderShareImage(card: Card): Promise<Uint8Array<ArrayBuffer>> {
  const svg = await satori(layout(card) as unknown as Parameters<typeof satori>[0], { width: IMAGE_WIDTH, height: IMAGE_HEIGHT, fonts: loadFonts() });
  // The text is already outlines in the SVG; resvg must not look for system fonts.
  const png = new Resvg(svg, { fitTo: { mode: 'width', value: IMAGE_WIDTH }, font: { loadSystemFonts: false } }).render().asPng();
  return new Uint8Array(png);
}
