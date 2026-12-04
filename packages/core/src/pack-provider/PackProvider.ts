/**
 * Pack Provider Interface
 *
 * An abstraction a host can implement to supply rule packs from any source
 * (files, a plugin, a service) without core knowing how they are stored or
 * delivered. Core itself contains no provider implementation.
 *
 * @module pack-provider
 */

import type { RulePack } from '../types/IRule';

/**
 * Pack Provider Interface
 *
 * Only `loadPacks` is required.
 *
 * Usage:
 * ```typescript
 * import { setPackProvider, getPackProvider } from '@sentriflow/core';
 *
 * setPackProvider(myProvider);
 * const packs = await getPackProvider()?.loadPacks();
 * ```
 */
export interface IPackProvider {
  /**
   * Load all available rule packs
   *
   * @returns Promise resolving to array of rule packs
   * @throws Error if loading fails
   */
  loadPacks(): Promise<RulePack[]>;

  /**
   * Clean up resources
   *
   * Optional - called when provider is being replaced or application exits.
   * Should release any resources it holds.
   */
  destroy?(): void;
}

/**
 * Result of loading a single pack
 */
export interface PackLoadResult {
  /** The loaded rule pack */
  pack: RulePack;

  /** Source of the pack (file path, module name, etc.) */
  source: string;
}
