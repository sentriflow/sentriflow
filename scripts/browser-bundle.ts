/**
 * Builds the in-browser engine bundle (core + all built-in rules) for the
 * website playground. The entry is scripts/browser-entry.ts (`scanConfig`).
 * Usage: bun scripts/browser-bundle.ts <outfile>
 */
import { build } from 'esbuild';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

export async function buildBrowserBundle(
  outfile: string
): Promise<{ bytes: number; gzipBytes: number }> {
  await build({
    entryPoints: [join(import.meta.dir, 'browser-entry.ts')],
    bundle: true,
    platform: 'browser',
    format: 'esm',
    minify: true,
    target: 'es2022',
    outfile,
    logLevel: 'silent',
  });
  const out = readFileSync(outfile);
  return { bytes: out.length, gzipBytes: gzipSync(out).length };
}

if (import.meta.main) {
  const outfile = process.argv[2];
  if (!outfile) {
    console.error('usage: bun scripts/browser-bundle.ts <outfile>');
    process.exit(2);
  }
  const { bytes, gzipBytes } = await buildBrowserBundle(outfile);
  console.log(`${outfile}: ${bytes} bytes, ${gzipBytes} gzip`);
}
