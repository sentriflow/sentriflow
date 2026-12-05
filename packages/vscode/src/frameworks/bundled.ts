/**
 * The framework mappings bundled at build time. build.mjs defines
 * __SENTRIFLOW_FRAMEWORKS__ from scripts/framework-data.ts (`frameworkDefine`):
 * the frameworks the website publishes, never CIS. Source runs and tests have
 * no such define, so the index is empty there.
 *
 * Pure module: no `vscode` import.
 */
import { buildFrameworkIndex, type BundledFramework, type FrameworkIndex } from './frameworkIndex';

declare const __SENTRIFLOW_FRAMEWORKS__: readonly BundledFramework[];

export const frameworkIndex: FrameworkIndex = buildFrameworkIndex(
  typeof __SENTRIFLOW_FRAMEWORKS__ === 'undefined' ? [] : __SENTRIFLOW_FRAMEWORKS__,
);
