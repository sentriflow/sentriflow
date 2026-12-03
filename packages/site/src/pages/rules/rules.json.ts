/** The public rule list as JSON (site design 3.3). Fields only; no content text, no examples. */
import type { APIRoute } from 'astro';
import { getSiteData } from '../../lib/data';
import { rulesJson } from '../../lib/rules-json';
import { ORIGIN } from '../../lib/site';

export const GET: APIRoute = () => {
  const { build, rules } = getSiteData();
  return new Response(`${JSON.stringify(rulesJson(build, rules, ORIGIN), null, 2)}\n`, { headers: { 'Content-Type': 'application/json; charset=utf-8' } });
};
