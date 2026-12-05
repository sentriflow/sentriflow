import * as esbuild from 'esbuild';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { frameworkDefine } from './scripts/framework-data.ts';

/** A package.json next to this package, by path relative to this file. */
function readPackage(relativePath) {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), 'utf-8'));
}

const pkg = readPackage('./package.json');

/**
 * The engine and rule set versions shown in the Settings view's About section.
 * The engine (@sentriflow/core) and the built-in rules (@sentriflow/rules-default)
 * are bundled, so their versions are fixed at build time. Tests pass their own
 * `read` to check which package each version comes from (test/about.test.ts).
 *
 * @param {(relativePath: string) => { version: string }} [read]
 * @returns {{ __CORE_VERSION__: string, __RULES_VERSION__: string }}
 */
export function versionDefine(read = readPackage) {
  const corePkg = read('../core/package.json');
  const rulesPkg = read('../rules-default/package.json');
  return {
    __CORE_VERSION__: JSON.stringify(corePkg.version),
    __RULES_VERSION__: JSON.stringify(rulesPkg.version),
  };
}

const isWatch = process.argv.includes('--watch');
const isDev = process.argv.includes('--dev');

/**
 * The esbuild options. `read` gives the package.json files (this package's,
 * core's and rules-default's); tests pass their own to check the versions the
 * bundle carries.
 *
 * @param {(relativePath: string) => { version: string }} [read]
 * @returns {import('esbuild').BuildOptions}
 */
export function createBuildOptions(read = readPackage) {
  return {
    // Paths below are relative to this package, wherever the build is started from
    absWorkingDir: fileURLToPath(new URL('.', import.meta.url)),
    entryPoints: ['./src/extension.ts'],
    bundle: true,
    outfile: 'dist/extension.js',
    external: ['vscode'],
    format: 'cjs',
    platform: 'node',
    define: {
      __VERSION__: JSON.stringify(read('./package.json').version),
      ...versionDefine(read),
      // The published framework mappings (scripts/framework-data.ts; read by src/frameworks/bundled.ts).
      ...frameworkDefine(),
    },
    alias: {
      // Core package sub-paths (more specific first)
      '@sentriflow/core/helpers/arista': '../core/src/helpers/arista/index.ts',
      '@sentriflow/core/helpers/aruba': '../core/src/helpers/aruba/index.ts',
      '@sentriflow/core/helpers/cisco': '../core/src/helpers/cisco/index.ts',
      '@sentriflow/core/helpers/common': '../core/src/helpers/common/index.ts',
      '@sentriflow/core/helpers/cumulus': '../core/src/helpers/cumulus/index.ts',
      '@sentriflow/core/helpers/extreme': '../core/src/helpers/extreme/index.ts',
      '@sentriflow/core/helpers/fortinet': '../core/src/helpers/fortinet/index.ts',
      '@sentriflow/core/helpers/huawei': '../core/src/helpers/huawei/index.ts',
      '@sentriflow/core/helpers/juniper': '../core/src/helpers/juniper/index.ts',
      '@sentriflow/core/helpers/mikrotik': '../core/src/helpers/mikrotik/index.ts',
      '@sentriflow/core/helpers/nokia': '../core/src/helpers/nokia/index.ts',
      '@sentriflow/core/helpers/paloalto': '../core/src/helpers/paloalto/index.ts',
      '@sentriflow/core/helpers/vyos': '../core/src/helpers/vyos/index.ts',
      '@sentriflow/core/helpers': '../core/src/helpers/index.ts',
      '@sentriflow/core': '../core/src/index.ts',
      // Rule helpers (legacy paths)
      '@sentriflow/rule-helpers/arista': '../rule-helpers/src/arista/index.ts',
      '@sentriflow/rule-helpers/aruba': '../rule-helpers/src/aruba/index.ts',
      '@sentriflow/rule-helpers/cisco': '../rule-helpers/src/cisco/index.ts',
      '@sentriflow/rule-helpers/common': '../rule-helpers/src/common/index.ts',
      '@sentriflow/rule-helpers/cumulus': '../rule-helpers/src/cumulus/index.ts',
      '@sentriflow/rule-helpers/extreme': '../rule-helpers/src/extreme/index.ts',
      '@sentriflow/rule-helpers/fortinet': '../rule-helpers/src/fortinet/index.ts',
      '@sentriflow/rule-helpers/huawei': '../rule-helpers/src/huawei/index.ts',
      '@sentriflow/rule-helpers/juniper': '../rule-helpers/src/juniper/index.ts',
      '@sentriflow/rule-helpers/mikrotik': '../rule-helpers/src/mikrotik/index.ts',
      '@sentriflow/rule-helpers/nokia': '../rule-helpers/src/nokia/index.ts',
      '@sentriflow/rule-helpers/paloalto': '../rule-helpers/src/paloalto/index.ts',
      '@sentriflow/rule-helpers/vyos': '../rule-helpers/src/vyos/index.ts',
    },
    ...(isDev ? {} : {
      minify: true,
      treeShaking: true,
      drop: ['debugger'],
    }),
    charset: 'utf8',
  };
}

export const buildOptions = createBuildOptions();

// Build only when run (`bun build.mjs`), not when a test imports this file
if (import.meta.main) {
  if (isWatch) {
    const ctx = await esbuild.context(buildOptions);
    await ctx.watch();
    console.log(`Watching for changes... (v${pkg.version})`);
  } else {
    await esbuild.build(buildOptions);
    console.log(`Built extension v${pkg.version}${isDev ? ' (dev)' : ''}`);
  }
}
