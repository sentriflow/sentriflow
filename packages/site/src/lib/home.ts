/** Home-page copy that depends on what is already true (plan 1b, site design 10.12). */

/**
 * True when `version` is at or above `min`, by semver precedence: a prerelease
 * ranks below its release, so 0.11.0-rc.1 is below 0.11.0. Build metadata is
 * ignored. A string that is not a version is never at or above anything.
 */
export function versionAtLeast(version: string, min: string): boolean {
  const a = parse(version);
  const b = parse(min);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    const x = a.core[i] ?? 0;
    const y = b.core[i] ?? 0;
    if (x !== y) return x > y;
  }
  // Equal cores: no prerelease beats any prerelease.
  if (a.pre.length === 0) return true;
  if (b.pre.length === 0) return false;
  const n = Math.max(a.pre.length, b.pre.length);
  for (let i = 0; i < n; i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined) return false; // fewer fields ranks lower
    if (y === undefined) return true;
    if (x === y) continue;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) return Number(x) > Number(y);
    if (xn !== yn) return yn; // numeric fields rank below alphanumeric ones
    return x > y;
  }
  return true;
}

function parse(v: string): { core: number[]; pre: string[] } | undefined {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
  if (!m) return undefined;
  return { core: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split('.') : [] };
}

/** The first release whose CLI links findings to their rule pages. */
export const RULE_LINKS_SINCE = '0.11.0';

/** True when the CLI at `version` emits a rule-page link (SARIF helpUri) with each finding. */
export function ruleLinksShipped(version: string): boolean {
  return versionAtLeast(version, RULE_LINKS_SINCE);
}

/**
 * Claim 2 of "Check it yourself" (site design 4.5). Its last sentence is only
 * said when it is true: the CLI links from 0.11.0 on, the extension once the
 * owner flips VSCODE_RULE_LINKS.
 */
export function claim2(version: string, vscodeLinks: boolean): string {
  const base =
    'Each rule has a permanent address with a config that fails, a config that passes, the exact message, and how to fix or suppress it.';
  if (!ruleLinksShipped(version)) return base;
  return `${base} ${vscodeLinks ? 'The CLI and the extension link to it.' : 'The CLI links to it.'}`;
}
