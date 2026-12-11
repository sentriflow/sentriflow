/**
 * Builds the in-browser engine bundle (core + all built-in rules) for the
 * website playground. The entry is scripts/browser-entry.ts (`scanConfig`)
 * unless `options.entry` names another one; `options.alias` maps import
 * specifiers to files (the playground worker imports `@engine/browser-entry`,
 * which packages/site/scripts/build-playground.ts points at the engine root).
 * Usage: bun scripts/browser-bundle.ts <outfile>
 */
import { build } from 'esbuild';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';

export interface BrowserBundleOptions {
  /** Entry file; default scripts/browser-entry.ts. */
  entry?: string;
  /** Engine checkout when the site builds against a separate release. */
  engineRoot?: string;
  /** Import specifier to absolute file path, e.g. `{ '@engine/browser-entry': '<root>/scripts/browser-entry.ts' }`. */
  alias?: Record<string, string>;
}

export async function buildBrowserBundle(
  outfile: string,
  options: BrowserBundleOptions = {}
): Promise<{ bytes: number; gzipBytes: number }> {
  await build({
    entryPoints: [options.entry ?? join(import.meta.dir, 'browser-entry.ts')],
    ...(options.alias ? { alias: options.alias } : {}),
    // Only the dedicated sanitiser has no rule engine. Keep the complete
    // document API in the scanner, worker and any custom entry.
    define: {
      __SF_SANITIZE_ONLY__: String(!!options.entry &&
        resolve(options.entry) === resolve(options.engineRoot ?? join(import.meta.dir, '..'), 'scripts/browser-sanitize-entry.ts')),
    },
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
