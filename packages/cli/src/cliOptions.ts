import { readFileSync } from 'fs';
import type { RuleResult } from '@sentriflow/core';

/** Severity thresholds accepted by --fail-on. */
export const FAIL_ON_LEVELS = ['error', 'warning', 'info', 'never'] as const;
export type FailOnLevel = (typeof FAIL_ON_LEVELS)[number];

const SEVERITY_RANK: Record<RuleResult['level'], number> = {
  info: 0,
  warning: 1,
  error: 2,
};

/** Parse and validate a --fail-on value (case-insensitive). */
export function parseFailOn(value: string): FailOnLevel {
  const v = value.trim().toLowerCase();
  const match = FAIL_ON_LEVELS.find((l) => l === v);
  if (!match) {
    throw new Error(
      `Invalid --fail-on value '${value}'. Expected one of: ${FAIL_ON_LEVELS.join(', ')}`
    );
  }
  return match;
}

/** Output formats accepted by -f/--format. */
export const OUTPUT_FORMATS = ['json', 'human', 'sarif'] as const;
export type OutputFormat = (typeof OUTPUT_FORMATS)[number];

/** Parse and validate a -f/--format value (case-insensitive). */
export function parseFormat(value: string): OutputFormat {
  const v = value.trim().toLowerCase();
  const match = OUTPUT_FORMATS.find((f) => f === v);
  if (!match) {
    throw new Error(
      `Invalid --format value '${value}'. Expected one of: ${OUTPUT_FORMATS.join(', ')}`
    );
  }
  return match;
}

/** Output formats accepted by --list-format (for --list-rules). */
export const LIST_FORMATS = ['table', 'json', 'csv'] as const;
export type ListFormat = (typeof LIST_FORMATS)[number];

/** Parse and validate a --list-format value (case-insensitive). */
export function parseListFormat(value: string): ListFormat {
  const v = value.trim().toLowerCase();
  const match = LIST_FORMATS.find((f) => f === v);
  if (!match) {
    throw new Error(
      `Invalid --list-format value '${value}'. Expected one of: ${LIST_FORMATS.join(', ')}`
    );
  }
  return match;
}

/** True when a failed result meets the severity threshold and optional rule gate. */
export function shouldFail(
  results: readonly RuleResult[],
  threshold: FailOnLevel,
  gateRuleIds?: ReadonlySet<string>,
): boolean {
  if (threshold === 'never') return false;
  const min = SEVERITY_RANK[threshold];
  return results.some((r) =>
    !r.passed && SEVERITY_RANK[r.level] >= min &&
    (!gateRuleIds?.size || gateRuleIds.has(r.ruleId.toUpperCase()))
  );
}

/** Parse comma-separated extensions; accepts leading dots and any case. */
export function normalizeExtensions(value: string): string[] {
  return value
    .split(',')
    .map((e) => e.trim().replace(/^\.+/, '').toLowerCase())
    .filter((e) => e.length > 0);
}

/** The core package's package.json, for source runs (the bundle gets __CORE_VERSION__ instead). */
export const CORE_PACKAGE_JSON = new URL('../../core/package.json', import.meta.url);
export const RULES_PACKAGE_JSON = new URL('../../rules-default/package.json', import.meta.url);

/** Use the build-injected version, else read it from package.json (source runs). */
export function resolveVersion(
  injected: string | undefined,
  pkgUrl: URL = new URL('../package.json', import.meta.url)
): string {
  if (injected !== undefined) return injected;
  try {
    const pkg: unknown = JSON.parse(
      readFileSync(pkgUrl, 'utf-8')
    );
    if (pkg && typeof pkg === 'object' && 'version' in pkg && typeof pkg.version === 'string') {
      return pkg.version;
    }
  } catch {
    // fall through
  }
  return 'unknown';
}
