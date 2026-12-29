/**
 * Builds the in-browser engine bundle (core + all built-in rules) for the
 * website playground. The entry is scripts/browser-entry.ts (`scanConfig`)
 * unless `options.entry` names another one; `options.alias` maps import
 * specifiers to files (the playground worker imports `@engine/browser-entry`,
 * which packages/site/scripts/build-playground.ts points at the engine root).
 * Usage: bun scripts/browser-bundle.ts <outfile>
 */
import { build, type Plugin } from 'esbuild';
import ts from 'typescript';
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

// The scanner returns findings and links to the rule pages. Only those pages,
// the CLI, the editor and reports need the full remediation guidance. Omit
// literal metadata strings at build time, leaving check code, messages, JSON
// rules and any computed values untouched.
const omitRuleGuidance: Plugin = {
  name: 'omit-rule-guidance',
  setup(builder) {
    builder.onLoad({ filter: /[/\\]packages[/\\]rules-default[/\\]src[/\\].*\.ts$/ }, ({ path }) => {
      const source = readFileSync(path, 'utf8');
      if (!source.includes('remediation')) return undefined;
      const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest);
      let offset = 0;
      let contents = '';
      function visit(node: ts.Node): void {
        if (ts.isPropertyAssignment(node) && node.name.getText(file) === 'metadata' && ts.isObjectLiteralExpression(node.initializer)) {
          for (const field of node.initializer.properties) {
            if (!ts.isPropertyAssignment(field) || field.name.getText(file) !== 'remediation' || !ts.isStringLiteralLike(field.initializer)) continue;
            contents += source.slice(offset, field.initializer.getStart(file)) + "''";
            offset = field.initializer.end;
          }
          return;
        }
        ts.forEachChild(node, visit);
      }
      visit(file);
      return { contents: contents + source.slice(offset), loader: 'ts' };
    });
  },
};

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
    plugins: !options.entry || options.alias?.['@engine/browser-entry'] ? [omitRuleGuidance] : [],
    bundle: true,
    platform: 'browser',
    format: 'esm',
    // Keep licence notices with their code so the worker and masking harnesses
    // can read the final ESM export without stripping trailing comments.
    legalComments: 'inline',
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
