import * as esbuild from 'esbuild';
import { readFileSync } from 'fs';

const pkg = JSON.parse(readFileSync('./package.json', 'utf-8'));
const corePkg = JSON.parse(readFileSync('../core/package.json', 'utf-8'));
const rulesPkg = JSON.parse(readFileSync('../rules-default/package.json', 'utf-8'));

await esbuild.build({
  entryPoints: ['./index.ts'],
  bundle: true,
  outfile: 'dist/index.js',
  format: 'esm',
  platform: 'node',
  target: 'node22',
  external: ['commander'],
  banner: {
    js: [
      '#!/usr/bin/env node',
      "import { createRequire } from 'module';",
      'const require = createRequire(import.meta.url);',
    ].join('\n'),
  },
  define: {
    __VERSION__: JSON.stringify(pkg.version),
    __CORE_VERSION__: JSON.stringify(corePkg.version),
    __RULES_VERSION__: JSON.stringify(rulesPkg.version),
  },
});

console.log(`Built CLI v${pkg.version}`);
