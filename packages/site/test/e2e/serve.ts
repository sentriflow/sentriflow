/**
 * Serves dist/ over HTTP with the headers public/_headers assigns to each path.
 * Used by Playwright's webServer: `bun test/e2e/serve.ts` (PORT, default 4321).
 * SITE_DIST serves another build instead (test/e2e/serve-frameworks.ts).
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { headersFor, parseHeaders } from './headers';

const DIST = resolve(process.env['SITE_DIST'] || join(import.meta.dir, '..', '..', 'dist'));
const PORT = Number(process.env['PORT'] ?? 4321);
const blocks = parseHeaders(readFileSync(join(DIST, '_headers'), 'utf8'));

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.xml': 'application/xml',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.gif': 'image/gif',
};

function resolveFile(pathname: string): string | undefined {
  const target = resolve(DIST, '.' + pathname);
  if (target !== DIST && !target.startsWith(DIST + sep)) return undefined;
  if (existsSync(target) && statSync(target).isFile()) return target;
  const index = join(target, 'index.html');
  if (existsSync(index) && statSync(index).isFile()) return index;
  return undefined;
}

Bun.serve({
  port: PORT,
  fetch(req) {
    const pathname = decodeURIComponent(new URL(req.url).pathname);
    const file = resolveFile(pathname);
    if (!file) {
      return new Response(readFileSync(join(DIST, '404.html')), { status: 404, headers: { 'content-type': TYPES['.html'] ?? '', ...headersFor(blocks, pathname) } });
    }
    return new Response(readFileSync(file), {
      headers: { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream', ...headersFor(blocks, pathname) },
    });
  },
});
console.log(`serving ${DIST} on http://localhost:${PORT}`);
