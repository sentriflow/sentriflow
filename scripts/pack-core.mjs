// Stage the npm manifest separately so workspace tools still resolve TypeScript source.
import { build } from 'esbuild';
import ts from 'typescript';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = 'packages/core';
const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const out = join(root, 'dist');
mkdirSync(out, { recursive: true });
const stage = mkdtempSync(join(out, 'stage-'));
try {
  for (const file of manifest.files) cpSync(join(root, file), join(stage, file), { recursive: true });
  // The runtime bundles the hash library. Ship the notice API declaration so
  // consumers of the source-based types need no build-time hash dependency.
  const notices = join(stage, 'src/consistency/notices.ts');
  const declaration = ts.transpileDeclaration(readFileSync(notices, 'utf8'), {
    fileName: notices, reportDiagnostics: true,
  });
  if (declaration.diagnostics?.length) {
    throw new Error(declaration.diagnostics.map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('\n'));
  }
  writeFileSync(join(stage, 'src/consistency/notices.d.ts'), declaration.outputText);
  rmSync(notices);
  const entries = [];
  for (const [key, source] of Object.entries(manifest.exports)) {
    if (!source.endsWith('.ts')) continue;
    entries.push(join(root, source));
    manifest.exports[key] = { types: source, default: source.replace('./src/', './esm/').replace(/\.ts$/, '.js') };
  }
  manifest.module = manifest.exports['.'].default;
  manifest.types = manifest.exports['.'].types;
  manifest.files.push('esm');
  // Splitting shares class identities and registries between entry points.
  await build({
    entryPoints: entries, outbase: join(root, 'src'), outdir: join(stage, 'esm'),
    bundle: true, splitting: true, format: 'esm', platform: 'neutral', target: 'es2022',
  });
  writeFileSync(join(stage, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  const [{ filename }] = JSON.parse(execFileSync('npm', ['pack', '--json', '--ignore-scripts'], {
    cwd: stage, encoding: 'utf8',
  }));
  renameSync(join(stage, filename), join(out, 'core.tgz'));
} finally {
  rmSync(stage, { recursive: true, force: true });
}
