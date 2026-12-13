/**
 * Builds the playground's scripts before `astro build` (plan 1b Task 3):
 *
 *   public/play/engine.<hash8>.js   the engine worker: src/play/worker.ts with the
 *                                   engine root's scripts/browser-entry.ts (ESM)
 *   public/play/play.<hash8>.js     the page script: src/play/ui.ts
 *   public/play/share.<hash8>.js    the "Sanitise to share" panel: src/play/share.ts,
 *                                   which the page script imports on the first click
 *. Site code, so it is built from every
 *                                   engine root; without a sanitiser it is never loaded.
 *   public/play/sanitize.<hash8>.js the config sanitiser: the engine root's
 *                                   scripts/browser-sanitize-entry.ts (ESM), which
 *                                   the worker imports on the first sanitise request
 *                                   (ruling A14). Only when the engine root has that
 *                                   file: an older release has none, and its
 *                                   presence is the playground's capability to sanitise.
 *   public/play/examples/<ID>.js    `export default {"vendor":"<id>","text":"<failing example>"}`
 *                                   for every rule with examples in the engine root
 *   src/data/playground-assets.json `{ engine, ui, share, sanitize? }`: the scripts' URLs
 *
 * <hash8> is the first 8 hex digits of the file's SHA-256. public/play/ is
 * rebuilt from scratch, so no stale script is left behind. Every output is
 * generated and git-ignored.
 *
 * Engine root as in scripts/site-data.ts: SENTRIFLOW_ENGINE_ROOT, else this
 * repo. The deploy job sets it to the latest release tag (scripts/site-engine-root.sh).
 *
 *   bun scripts/build-playground.ts
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync } from 'node:zlib';
import { buildBrowserBundle, type BrowserBundleOptions } from '../../../scripts/browser-bundle';
import { EXAMPLE_VENDOR_IDS } from '../../../scripts/site-data/example-vendors';
import type { PlaygroundAssets } from '../src/lib/types';

const SITE = resolve(import.meta.dir, '..');
const REPO = resolve(SITE, '..', '..');
const ENTRY = 'scripts/browser-entry.ts';
const SANITIZE_ENTRY = 'scripts/browser-sanitize-entry.ts';
const EXAMPLES = 'packages/rules-default/examples/index.ts';

export class PlaygroundBuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PlaygroundBuildError';
  }
}

/** The part of the engine root's examples module the playground reads. */
interface ExamplesModule {
  RULE_EXAMPLES?: Readonly<Record<string, { vendor: string; fail: string }>>;
}

const hash8 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex').slice(0, 8);

/** Bundles `entry` and writes it to `<dir>/<name>.<hash8>.js`; returns the file name and its bytes. */
async function hashedBundle(
  dir: string,
  name: string,
  entry: string,
  options: Omit<BrowserBundleOptions, 'entry'> = {},
): Promise<{ file: string; bytes: Buffer }> {
  const tmp = join(mkdtempSync(join(tmpdir(), 'build-playground-')), `${name}.js`);
  try {
    await buildBrowserBundle(tmp, { ...options, entry });
    const bytes = readFileSync(tmp);
    const file = `${name}.${hash8(bytes)}.js`;
    writeFileSync(join(dir, file), bytes);
    return { file, bytes };
  } finally {
    rmSync(resolve(tmp, '..'), { recursive: true, force: true });
  }
}

/** One module per rule with examples: the site vendor id and the failing example only. */
async function writeExamples(engineRoot: string, dir: string): Promise<number> {
  const path = join(engineRoot, EXAMPLES);
  if (!existsSync(path)) throw new PlaygroundBuildError(`${engineRoot} has no ${EXAMPLES}`);
  let mod: ExamplesModule;
  try {
    mod = (await import(pathToFileURL(path).href)) as ExamplesModule;
  } catch (e) {
    throw new PlaygroundBuildError(`Cannot load ${EXAMPLES}: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!mod.RULE_EXAMPLES) throw new PlaygroundBuildError(`${EXAMPLES} does not export RULE_EXAMPLES`);
  mkdirSync(dir, { recursive: true });
  let count = 0;
  for (const [id, example] of Object.entries(mod.RULE_EXAMPLES)) {
    if (!/^[A-Z0-9][A-Z0-9_-]*$/.test(id)) throw new PlaygroundBuildError(`Rule id "${id}" is not a safe file name`);
    const vendor = EXAMPLE_VENDOR_IDS[example.vendor];
    if (vendor === undefined) throw new PlaygroundBuildError(`Rule ${id}: example vendor "${example.vendor}" is not a site vendor`);
    writeFileSync(join(dir, `${id}.js`), `export default ${JSON.stringify({ vendor, text: example.fail })};\n`);
    count++;
  }
  return count;
}

export async function buildPlayground(engineRoot: string, site: string = SITE): Promise<PlaygroundAssets> {
  const entry = join(engineRoot, ENTRY);
  if (!existsSync(entry)) {
    throw new PlaygroundBuildError(
      `${engineRoot} has no ${ENTRY}: the playground needs an engine root from release 0.11.0 or later (SENTRIFLOW_ENGINE_ROOT)`,
    );
  }
  const out = join(site, 'public', 'play');
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });

  const engine = await hashedBundle(out, 'engine', join(site, 'src', 'play', 'worker.ts'), {
    alias: {
      '@engine/browser-entry': entry,
      '@engine/parser': join(engineRoot, 'packages/core/src/index.ts'),
    },
  });
  const ui = await hashedBundle(out, 'play', join(site, 'src', 'play', 'ui.ts'));
  const share = await hashedBundle(out, 'share', join(site, 'src', 'play', 'share.ts'));
  const sanitizeEntry = join(engineRoot, SANITIZE_ENTRY);
  const sanitize = existsSync(sanitizeEntry) ? await hashedBundle(out, 'sanitize', sanitizeEntry, { engineRoot }) : undefined;
  const examples = await writeExamples(engineRoot, join(out, 'examples'));

  const assets: PlaygroundAssets = {
    engine: `/play/${engine.file}`,
    ui: `/play/${ui.file}`,
    share: `/play/${share.file}`,
    ...(sanitize ? { sanitize: `/play/${sanitize.file}` } : {}),
  };
  const assetsFile = join(site, 'src', 'data', 'playground-assets.json');
  mkdirSync(resolve(assetsFile, '..'), { recursive: true });
  writeFileSync(assetsFile, `${JSON.stringify(assets)}\n`);

  const size = (b: Buffer): string => `${b.length} bytes, ${gzipSync(b).length} gzip`;
  const sanitizeNote = sanitize ? `sanitiser ${assets.sanitize} (${size(sanitize.bytes)})` : `no sanitiser (the engine root has no ${SANITIZE_ENTRY})`;
  console.log(
    `build-playground: engine ${assets.engine} (${size(engine.bytes)}); ui ${assets.ui} (${size(ui.bytes)}); share ${assets.share} (${size(share.bytes)}); ${sanitizeNote}; ${examples} example modules (engine root ${engineRoot})`,
  );
  return assets;
}

if (import.meta.main) {
  const engineRoot = resolve(process.env['SENTRIFLOW_ENGINE_ROOT'] || REPO);
  buildPlayground(engineRoot).catch((e: unknown) => {
    console.error(`build-playground: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  });
}
