#!/usr/bin/env node

/**
 * Version bump script for SentriFlow monorepo.
 * npm packages and VS Code extension have independent versioning.
 *
 * Usage:
 *   node scripts/bump-version.mjs <version>           # npm packages only
 *   node scripts/bump-version.mjs --vscode <version>  # VS Code extension only
 *
 * Examples:
 *   node scripts/bump-version.mjs 1.3.0
 *   node scripts/bump-version.mjs 1.3.0-rc.1
 *   node scripts/bump-version.mjs --vscode 1.0.0
 *
 * Only the "version" line of each file is rewritten, so formatting and line
 * endings are kept. For a final npm version (no "-" suffix) the default of the
 * action's `version` input in action.yml is pinned to the same version, so a
 * tagged action runs the CLI it was released with (ADR 0009 section 6).
 * Prereleases leave action.yml alone. The VS Code Marketplace does not accept
 * semver prerelease suffixes, so --vscode rejects them.
 */

import { execFileSync } from 'child_process';
import { readFileSync, writeFileSync } from 'fs';
import { join, dirname, resolve } from 'path';
import { fileURLToPath } from 'url';

const SEMVER = /^\d+\.\d+\.\d+(-[\w.]+)?$/;

/**
 * Set the top-level "version" of a package.json text (2-space indented).
 * @param {string} text
 * @param {string} version
 * @returns {string}
 */
export function setPackageVersion(text, version) {
  const re = /^( {2}"version":\s*")[^"]*(")/m;
  if (!re.test(text)) throw new Error('No top-level "version" field found');
  return text.replace(re, `$1${version}$2`);
}

/**
 * Set the default of the `version` input in action.yml.
 * @param {string} text
 * @param {string} version
 * @returns {string}
 */
export function setActionVersionDefault(text, version) {
  const re = /(\n {2}version:\r?\n(?: {4}.*\r?\n)*? {4}default: ')[^']*(')/;
  if (!re.test(text)) throw new Error('No default for the "version" input found in action.yml');
  return text.replace(re, `$1${version}$2`);
}

function main() {
  const rootDir = join(dirname(fileURLToPath(import.meta.url)), '..');

  const isVscode = process.argv[2] === '--vscode';
  const version = isVscode ? process.argv[3] : process.argv[2];

  if (!version) {
    console.error('Usage:');
    console.error('  node scripts/bump-version.mjs <version>           # npm packages');
    console.error('  node scripts/bump-version.mjs --vscode <version>  # VS Code extension');
    console.error('');
    console.error('Examples:');
    console.error('  node scripts/bump-version.mjs 1.3.0');
    console.error('  node scripts/bump-version.mjs --vscode 1.0.0');
    process.exit(1);
  }

  // Validate semver format
  if (!SEMVER.test(version)) {
    console.error(`Invalid version format: ${version}`);
    console.error('Expected format: X.Y.Z or X.Y.Z-tag');
    process.exit(1);
  }

  const isPrerelease = version.includes('-');
  if (isVscode && isPrerelease) {
    console.error(`The VS Code Marketplace does not accept prerelease versions: ${version}`);
    process.exit(1);
  }

  // npm packages (core, cli, rules-default) share version with root
  const npmPackagePaths = [
    'package.json',
    'packages/core/package.json',
    'packages/cli/package.json',
    'packages/rules-default/package.json',
  ];

  // VS Code extension has independent versioning
  const vscodePackagePaths = ['packages/vscode/package.json'];

  const packagePaths = isVscode ? vscodePackagePaths : npmPackagePaths;
  const target = isVscode ? 'VS Code extension' : 'npm packages';

  console.log(`Bumping ${target} to ${version}\n`);

  for (const pkgPath of packagePaths) {
    const fullPath = join(rootDir, pkgPath);
    const text = readFileSync(fullPath, 'utf-8');
    const oldVersion = JSON.parse(text).version;
    writeFileSync(fullPath, setPackageVersion(text, version));
    console.log(`  ${pkgPath}: ${oldVersion} → ${version}`);
  }

  if (!isVscode) {
    const actionPath = join(rootDir, 'action.yml');
    if (isPrerelease) {
      console.log('  action.yml: left unchanged (prerelease)');
    } else {
      writeFileSync(actionPath, setActionVersionDefault(readFileSync(actionPath, 'utf-8'), version));
      console.log(`  action.yml: version input default → ${version}`);
    }
  }

  // bun.lock records the workspace package versions; refresh it so CI's
  // `bun install --frozen-lockfile` sees a lockfile that matches
  try {
    execFileSync('bun', ['install'], { cwd: rootDir, stdio: 'ignore' });
    console.log('  bun.lock: workspace versions refreshed');
  } catch {
    console.log('  bun.lock: run `bun install` to refresh the workspace versions');
  }

  console.log('\nDone! Remember to rebuild packages before publishing.');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
