import rss from '@astrojs/rss';
import type { APIRoute } from 'astro';
import { readChangelog } from '../../lib/changelog';
import { links, ORIGIN } from '../../lib/site';

export const GET: APIRoute = () => {
  const site = ORIGIN + links.changelog;
  return rss({
    title: 'SentriFlow changelog',
    description: 'Release notes for SentriFlow.',
    site,
    items: readChangelog().map(({ version, date, html }) => ({
      title: `SentriFlow ${version}`,
      link: `${site}#v${version}`,
      pubDate: new Date(`${date}T00:00:00Z`),
      description: html,
    })),
  });
};
