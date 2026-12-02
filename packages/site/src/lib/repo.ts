/**
 * Build-time access to the repository the site is built from. Paths are found
 * from the working directory (Astro runs in packages/site) rather than from
 * import.meta.url, which points into the bundle once Astro has built it.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

let root: string | undefined;

/** The repository root: the nearest directory holding packages/cli/package.json. */
export function repoRoot(): string {
  if (root) return root;
  let dir = resolve(process.cwd());
  for (;;) {
    if (existsSync(join(dir, 'packages', 'cli', 'package.json'))) {
      root = dir;
      return dir;
    }
    const parent = dirname(dir);
    if (parent === dir) throw new Error(`repository root not found above ${process.cwd()}`);
    dir = parent;
  }
}

export function repoPath(relativePath: string): string {
  return join(repoRoot(), ...relativePath.split('/'));
}

/** The CLI version this site was built from, e.g. "0.10.0". */
export function cliVersion(): string {
  const pkg: unknown = JSON.parse(readFileSync(repoPath('packages/cli/package.json'), 'utf8'));
  if (typeof pkg === 'object' && pkg !== null && 'version' in pkg && typeof pkg.version === 'string') {
    return pkg.version;
  }
  throw new Error('packages/cli/package.json has no version');
}
