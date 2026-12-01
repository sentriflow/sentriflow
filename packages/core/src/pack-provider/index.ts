/**
 * Pack Provider System
 *
 * Registration and access for a host-supplied pack provider. Core ships no
 * provider of its own: loading packs from files, plugins or services is up
 * to the host (CLI plugin, editor extension).
 *
 * @module pack-provider
 */

export * from './PackProvider';

import type { IPackProvider } from './PackProvider';

/**
 * Currently registered pack provider (null when none is registered)
 */
let currentProvider: IPackProvider | null = null;

/**
 * Set the global pack provider
 *
 * Replaces (and destroys) any previously registered provider.
 *
 * @param provider - The pack provider to use
 *
 * @example
 * ```typescript
 * import { setPackProvider } from '@sentriflow/core';
 *
 * setPackProvider({ loadPacks: async () => [myRulePack] });
 * ```
 */
export function setPackProvider(provider: IPackProvider): void {
  // Clean up previous provider if it has a destroy method
  if (currentProvider?.destroy) {
    currentProvider.destroy();
  }

  currentProvider = provider;
}

/**
 * Get the current pack provider
 *
 * Returns the registered provider, or null if none is registered.
 *
 * @returns The current pack provider or null
 */
export function getPackProvider(): IPackProvider | null {
  return currentProvider;
}

/**
 * Check if a custom pack provider is registered
 *
 * @returns true if a custom provider is set
 */
export function hasPackProvider(): boolean {
  return currentProvider !== null;
}

/**
 * Clear the current pack provider
 *
 * Calls destroy() on the current provider if available.
 */
export function clearPackProvider(): void {
  if (currentProvider?.destroy) {
    currentProvider.destroy();
  }
  currentProvider = null;
}
