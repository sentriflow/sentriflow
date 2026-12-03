/** One share image per page, written to dist/og/<slug>.png at build time (site design 6.5). */
import type { APIRoute } from 'astro';
import { allCards } from '../../lib/og-cards';
import { renderShareImage } from '../../lib/og';

export function getStaticPaths() {
  return [...allCards().keys()].map((slug) => ({ params: { slug } }));
}

export const GET: APIRoute = async ({ params }) => {
  const card = allCards().get(params.slug ?? '');
  if (!card) return new Response('No such card', { status: 404 });
  const png = await renderShareImage(card);
  return new Response(png, { headers: { 'Content-Type': 'image/png' } });
};
