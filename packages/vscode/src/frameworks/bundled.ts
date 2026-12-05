/**
 * The framework mappings bundled at build time. build.mjs defines
 * __SENTRIFLOW_FRAMEWORKS__ from scripts/framework-data.ts (`frameworkDefine`):
 * the frameworks the website publishes, never CIS. Source runs and tests have
 * no such define, so the index is empty there.
 *
 * Pure module: no `vscode` import.
 */
import type { IRule } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { buildFrameworkIndex, type BundledFramework, type FrameworkIndex } from './frameworkIndex';

declare const __SENTRIFLOW_FRAMEWORKS__: readonly BundledFramework[];

export const frameworkIndex: FrameworkIndex = buildFrameworkIndex(
  typeof __SENTRIFLOW_FRAMEWORKS__ === 'undefined' ? [] : __SENTRIFLOW_FRAMEWORKS__,
);

/** An index with no frameworks: what a pack other than the built-in one is related to. */
export const NO_FRAMEWORKS: FrameworkIndex = buildFrameworkIndex([]);

const BUILT_IN_RULES: ReadonlySet<IRule> = new Set(allRules);

/**
 * True for a rule object of the built-in pack. The mappings were checked for
 * these rules only, so a custom rule or another extension's rule that reuses
 * a mapped id has no related controls.
 */
export function isBuiltInRule(rule: IRule): boolean {
  return BUILT_IN_RULES.has(rule);
}
