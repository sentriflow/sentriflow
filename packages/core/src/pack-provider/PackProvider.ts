/**
 * Pack Provider Interface
 *
 * An abstraction a host can implement to supply rule packs from any source
 * (files, a plugin, a service) without core knowing how they are stored or
 * delivered. Core itself contains no provider implementation.
 *
 * @module pack-provider
 */

import type { IRule, RulePack, RulePackMetadata } from '../types/IRule';

/**
 * Information about available pack updates
 */
export interface PackUpdateInfo {
  /** Feed/pack identifier */
  feedId: string;

  /** Currently cached version */
  currentVersion: string;

  /** Available version on server */
  availableVersion: string;

  /** Download size in bytes (if known) */
  downloadSize?: number;
}

/**
 * License status information
 */
export interface PackProviderLicenseStatus {
  /** Whether the license is currently valid */
  isValid: boolean;

  /** License tier */
  tier: 'basic' | 'professional' | 'enterprise' | string;

  /** List of entitled feed/pack IDs */
  entitledFeeds: string[];

  /** Whether currently operating in offline mode */
  isOffline?: boolean;

  /** ISO timestamp when cached license expires */
  cacheExpiresAt?: string;

  /** Number of packs available in cache */
  cachedPackCount?: number;

  /** Total number of rules available */
  totalRuleCount?: number;

  /** Whether updates are available */
  hasUpdates?: boolean;
}

/**
 * Pack Provider Interface
 *
 * Only `loadPacks` is required; update and status methods are optional
 * for providers that support them.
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
   * Check for available updates
   *
   * Optional - only implemented by cloud/network providers.
   * Local providers can return empty array.
   *
   * @returns Promise resolving to array of update info
   */
  checkForUpdates?(): Promise<PackUpdateInfo[]>;

  /**
   * Download and apply available updates
   *
   * Optional - only implemented by cloud/network providers.
   *
   * @param feedIds - Specific feeds to update (all if undefined)
   * @returns Promise resolving to number of packs updated
   */
  applyUpdates?(feedIds?: string[]): Promise<number>;

  /**
   * Get current license status
   *
   * Optional - only implemented by licensed providers.
   * OSS providers can return a default community status.
   *
   * @returns Promise resolving to license status
   */
  getLicenseStatus?(): Promise<PackProviderLicenseStatus>;

  /**
   * Clean up resources
   *
   * Optional - called when provider is being replaced or application exits.
   * Should clear sensitive data from memory.
   */
  destroy?(): void;
}

/**
 * Result of loading a single pack
 */
export interface PackLoadResult {
  /** The loaded rule pack */
  pack: RulePack;

  /** Source of the pack (file path, feed ID, etc.) */
  source: string;

  /** ISO timestamp when the pack expires (if applicable) */
  validUntil?: string;
}
