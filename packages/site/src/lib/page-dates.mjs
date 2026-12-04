// @ts-check
// Git dates for the static pages' sitemap lastmod (ruling C5), read by
// astro.config.mjs at build time.
import { execFileSync } from 'node:child_process';

/**
 * True in a shallow clone, where `git log` reaches only the tip commit and so
 * would date every page by it.
 * @param {string} cwd
 * @returns {boolean}
 */
export function isShallowRepository(cwd) {
  try {
    const out = execFileSync('git', ['rev-parse', '--is-shallow-repository'], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.trim() === 'true';
  } catch {
    return false;
  }
}

/**
 * One `git log` pass over `<siteRoot>/src/pages`: the newest commit date per
 * source file, keyed by its path under src/pages. Empty when git is unavailable
 * (an exported tarball) or the clone is shallow; static pages then carry the
 * release date.
 * @param {string} siteRoot
 * @returns {Map<string, string>}
 */
export function pageCommitDates(siteRoot) {
  /** @type {Map<string, string>} */
  const dates = new Map();
  if (isShallowRepository(siteRoot)) return dates;
  try {
    const out = execFileSync('git', ['log', '--format=@%cs', '--name-only', '--', 'src/pages'], { cwd: siteRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    let date = '';
    for (const line of out.split(/\r?\n/)) {
      if (line.startsWith('@')) date = line.slice(1);
      else if (line.trim() && date) {
        const file = line.trim().replace(/^packages\/site\/src\/pages\//, '').replace(/^src\/pages\//, '');
        if (!dates.has(file)) dates.set(file, date);
      }
    }
  } catch {
    // No git: static pages fall back to the release date.
  }
  return dates;
}

/**
 * The newest commit date (YYYY-MM-DD) of one file, path relative to `cwd`;
 * undefined without git, in a shallow clone, or for a file git does not know.
 * @param {string} cwd
 * @param {string} path
 * @returns {string | undefined}
 */
export function fileCommitDate(cwd, path) {
  if (isShallowRepository(cwd)) return undefined;
  try {
    const out = execFileSync('git', ['log', '-1', '--format=%cs', '--', path], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.trim() || undefined;
  } catch {
    return undefined;
  }
}
