/**
 * Configuration file loader for SentriFlow CLI
 * Supports: sentriflow.config.js, sentriflow.config.ts, .sentriflowrc.js, .sentriflowrc.ts
 */
import {
  SentriflowConfigError,
  RULE_ID_PATTERN,
  VALID_VENDOR_IDS,
  isValidVendorId,
  // JSON rules support
  validateJsonRuleFile,
  compileJsonRules,
  type JsonRuleFile,
  // Shared validation utilities (DRY)
  isValidRule,
  isValidRulePack,
  ruleAppliesToVendor,
} from '@sentriflow/core';
import type {
  IRule,
  RulePack,
  RuleVendor,
  PackDisableConfig,
} from '@sentriflow/core';
import {
  allRules as defaultRules,
  getRulesByVendor,
} from '@sentriflow/rules-default';
import { existsSync } from 'fs';
import { readFile as readFileAsync } from 'fs/promises';
import { resolve, dirname } from 'path';
import {
  validateConfigPath,
  validatePackPath,
  validateJsonRulesPath,
} from './security/pathValidator';
import {
  loadAndValidate,
  validatePathOrThrow,
  wrapLoadError,
  readPackHeader,
  isPlainPackFile,
  UnsupportedPackFormatError,
  PLAIN_PACK_PRIORITY,
} from './loaders';
import { describeLoadError } from './errorText';
import {
  PACK_HEADER_BYTES,
  DEFAULT_PLUGIN_PACK_PRIORITY,
  type PackLoaderPlugin,
} from './plugins';

/**
 * Directory scanning options from config file (FR-005)
 */
export interface DirectoryConfig {
  /** Regex patterns to exclude files (FR-006) */
  excludePatterns?: string[];
  /** File extensions to include (without dots) (FR-007) */
  extensions?: string[];
  /** Enable recursive directory scanning (FR-008) */
  recursive?: boolean;
  /** Maximum recursion depth (FR-009) */
  maxDepth?: number;
  /** Glob patterns to exclude (FR-010) */
  exclude?: string[];
}

/** Configuration file structure */
export interface SentriflowConfig {
  /** Additional rules to include (legacy, use rulePacks instead) */
  rules?: IRule[];

  /** Rule IDs to disable (legacy, use rulePacks instead) */
  disable?: string[];

  /** Whether to include default rules (default: true) */
  includeDefaults?: boolean;

  /** Rule packs to load (recommended) */
  rulePacks?: RulePack[];

  /** JSON rule file paths (relative to config file or absolute) */
  jsonRules?: string[];

  /** Directory scanning options (FR-005) */
  directory?: DirectoryConfig;

  /**
   * Filter out special IP ranges from IP summaries.
   * When enabled, filters out loopback, multicast, reserved, broadcast,
   * and documentation addresses. Keeps only public, private, and CGNAT addresses.
   * @default false
   */
  filterSpecialIps?: boolean;
}

/** Resolved configuration with final rule set */
export interface ResolvedConfig {
  rules: IRule[];
  disabledIds: Set<string>;
}

/** Config file names to search for (in order of priority) */
const CONFIG_FILES = [
  'sentriflow.config.ts',
  'sentriflow.config.js',
  '.sentriflowrc.ts',
  '.sentriflowrc.js',
];

/**
 * Find a config file in the given directory only (ADR 0008).
 * Parent directories are never searched: a config file is code, and a file
 * planted in a shared ancestor must not be executed.
 */
export function findConfigFile(dir: string): string | null {
  const currentDir = resolve(dir);
  for (const configFile of CONFIG_FILES) {
    const configPath = resolve(currentDir, configFile);
    if (existsSync(configPath)) {
      const validation = validateConfigPath(configPath);
      if (validation.valid) {
        return validation.canonicalPath!;
      }
    }
  }
  return null;
}

/**
 * Validates that an object conforms to the SentriflowConfig interface.
 */
function isValidSentriflowConfig(config: unknown): config is SentriflowConfig {
  if (typeof config !== 'object' || config === null) {
    return false;
  }

  const obj = config as Record<string, unknown>;

  // Validate optional 'rules' array
  if (obj.rules !== undefined) {
    if (!Array.isArray(obj.rules)) {
      return false;
    }
    // Basic validation of each rule
    for (const rule of obj.rules) {
      if (!isValidRule(rule)) {
        return false;
      }
    }
  }

  // Validate optional 'disable' array
  if (obj.disable !== undefined) {
    if (!Array.isArray(obj.disable)) {
      return false;
    }
    for (const id of obj.disable) {
      if (typeof id !== 'string') {
        return false;
      }
    }
  }

  // Validate optional 'includeDefaults' boolean
  if (
    obj.includeDefaults !== undefined &&
    typeof obj.includeDefaults !== 'boolean'
  ) {
    return false;
  }

  // Validate optional 'rulePacks' array
  if (obj.rulePacks !== undefined) {
    if (!Array.isArray(obj.rulePacks)) {
      return false;
    }
    for (const pack of obj.rulePacks) {
      if (!isValidRulePack(pack)) {
        return false;
      }
    }
  }

  // Validate optional 'jsonRules' array
  if (obj.jsonRules !== undefined) {
    if (!Array.isArray(obj.jsonRules)) {
      return false;
    }
    for (const path of obj.jsonRules) {
      if (typeof path !== 'string') {
        return false;
      }
    }
  }

  // Validate optional 'directory' config
  if (obj.directory !== undefined) {
    if (!isValidDirectoryConfig(obj.directory)) {
      return false;
    }
  }

  // Validate optional 'filterSpecialIps' boolean
  if (
    obj.filterSpecialIps !== undefined &&
    typeof obj.filterSpecialIps !== 'boolean'
  ) {
    return false;
  }

  return true;
}

/**
 * Validates that an object conforms to the DirectoryConfig interface.
 * TR-004: Validates structure, regex patterns, and type constraints.
 */
export function isValidDirectoryConfig(config: unknown): config is DirectoryConfig {
  if (config === null || config === undefined) {
    return false;
  }

  if (typeof config !== 'object') {
    return false;
  }

  const obj = config as Record<string, unknown>;

  // Validate excludePatterns: must be array of valid regex strings
  if (obj.excludePatterns !== undefined) {
    if (!Array.isArray(obj.excludePatterns)) {
      return false;
    }
    for (const pattern of obj.excludePatterns) {
      if (typeof pattern !== 'string') {
        return false;
      }
      // Validate regex syntax
      try {
        new RegExp(pattern);
      } catch {
        return false;
      }
    }
  }

  // Validate extensions: must be array of strings
  if (obj.extensions !== undefined) {
    if (!Array.isArray(obj.extensions)) {
      return false;
    }
    for (const ext of obj.extensions) {
      if (typeof ext !== 'string') {
        return false;
      }
    }
  }

  // Validate recursive: must be boolean
  if (obj.recursive !== undefined && typeof obj.recursive !== 'boolean') {
    return false;
  }

  // Validate maxDepth: must be number between 0 and 1000
  if (obj.maxDepth !== undefined) {
    if (typeof obj.maxDepth !== 'number') {
      return false;
    }
    if (obj.maxDepth < 0 || obj.maxDepth > 1000) {
      return false;
    }
  }

  // Validate exclude: must be array of strings
  if (obj.exclude !== undefined) {
    if (!Array.isArray(obj.exclude)) {
      return false;
    }
    for (const pattern of obj.exclude) {
      if (typeof pattern !== 'string') {
        return false;
      }
    }
  }

  return true;
}

import type { DirectoryScanOptions } from './scanner/DirectoryScanner';

/**
 * Merge CLI options with config file directory options.
 * TR-005: Arrays are merged (union), scalars use CLI precedence.
 */
export function mergeDirectoryOptions(
  cliOptions: Partial<DirectoryScanOptions>,
  configOptions: DirectoryConfig | undefined
): Partial<DirectoryScanOptions> {
  const result: Partial<DirectoryScanOptions> = {};

  // Start with CLI options
  if (cliOptions.excludePatterns) {
    result.excludePatterns = [...cliOptions.excludePatterns];
  } else {
    result.excludePatterns = [];
  }

  // Add config excludePatterns (compile strings to RegExp)
  if (configOptions?.excludePatterns) {
    for (const pattern of configOptions.excludePatterns) {
      try {
        const regex = new RegExp(pattern);
        result.excludePatterns.push(regex);
      } catch {
        // Skip invalid patterns (already validated by isValidDirectoryConfig)
      }
    }
  }

  // Merge exclude patterns (union)
  const excludeSet = new Set<string>();
  if (cliOptions.exclude) {
    for (const p of cliOptions.exclude) excludeSet.add(p);
  }
  if (configOptions?.exclude) {
    for (const p of configOptions.exclude) excludeSet.add(p);
  }
  result.exclude = [...excludeSet];

  // Scalar options: CLI wins if defined
  if (cliOptions.recursive !== undefined) {
    result.recursive = cliOptions.recursive;
  } else if (configOptions?.recursive !== undefined) {
    result.recursive = configOptions.recursive;
  }

  if (cliOptions.maxDepth !== undefined) {
    result.maxDepth = cliOptions.maxDepth;
  } else if (configOptions?.maxDepth !== undefined) {
    result.maxDepth = configOptions.maxDepth;
  }

  if (cliOptions.extensions !== undefined) {
    result.extensions = cliOptions.extensions;
  } else if (configOptions?.extensions !== undefined) {
    result.extensions = configOptions.extensions;
  }

  return result;
}

// Note: isValidRule is now imported from @sentriflow/core

// Note: isValidRulePack is now imported from @sentriflow/core

/**
 * Load configuration from a file.
 * Uses generic loader with path validation and structure checking.
 *
 * @param configPath - Path to the configuration file
 * @param baseDirs - SEC-011: Optional allowed base directories
 */
export async function loadConfigFile(
  configPath: string,
  baseDirs?: string[]
): Promise<SentriflowConfig> {
  return loadAndValidate<SentriflowConfig>({
    path: configPath,
    baseDirs,
    pathValidator: validateConfigPath,
    loader: async (p) => {
      const m = await import(p);
      return m.default ?? m;
    },
    validator: isValidSentriflowConfig,
    errorContext: 'config',
  });
}

/**
 * Load rules from an external file (for --rules flag).
 * Uses helpers for path validation and error handling.
 *
 * @param rulesPath - Path to the rules file
 * @param baseDirs - SEC-011: Optional allowed base directories
 */
export async function loadExternalRules(
  rulesPath: string,
  baseDirs?: string[]
): Promise<IRule[]> {
  const canonicalPath = validatePathOrThrow(
    rulesPath,
    validateConfigPath,
    'rules',
    baseDirs
  );

  return wrapLoadError(async () => {
    const module = await import(canonicalPath);
    const rules = module.default ?? module.rules ?? module;

    if (!Array.isArray(rules)) {
      throw new SentriflowConfigError('Rules file must export an array of rules');
    }

    // A rules file the user named explicitly must load completely: skipping
    // an invalid entry would silently disable the check it was meant to add.
    const validRules: IRule[] = [];
    const invalidIds: string[] = [];
    for (const rule of rules) {
      if (isValidRule(rule)) {
        validRules.push(rule);
      } else {
        // SEC-005: Sanitize error message
        invalidIds.push(
          typeof rule === 'object' && rule !== null && 'id' in rule
            ? String((rule as Record<string, unknown>).id).slice(0, 50)
            : 'unknown'
        );
      }
    }

    if (invalidIds.length > 0) {
      throw new SentriflowConfigError(
        `Invalid rule(s) in rules file: ${invalidIds.slice(0, 10).join(', ')}` +
          (invalidIds.length > 10 ? ` (+${invalidIds.length - 10} more)` : '') +
          ' (validation failed)'
      );
    }

    return validRules;
  }, 'rules');
}

/**
 * Load a JSON rules file that the user named explicitly (--json-rules or a
 * config `jsonRules` entry). A source the user asked for that cannot be loaded
 * must stop the run: skipping it would silently disable the checks it carried.
 */
async function loadJsonRulesOrFail(
  jsonPath: string,
  allowedBaseDirs?: string[]
): Promise<IRule[]> {
  try {
    return await loadJsonRules(jsonPath, allowedBaseDirs);
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Unknown error';
    throw new SentriflowConfigError(
      `Failed to load JSON rules '${jsonPath}': ${msg}`
    );
  }
}

/**
 * Load rules from a JSON rules file.
 * Uses helpers for path validation and error handling.
 *
 * @param jsonPath - Path to the JSON rules file
 * @param baseDirs - SEC-011: Optional allowed base directories
 */
export async function loadJsonRules(
  jsonPath: string,
  baseDirs?: string[]
): Promise<IRule[]> {
  const canonicalPath = validatePathOrThrow(
    jsonPath,
    validateJsonRulesPath,
    'JSON rules',
    baseDirs
  );

  return wrapLoadError(async () => {
    const content = await readFileAsync(canonicalPath, 'utf-8');
    let jsonData: unknown;

    try {
      jsonData = JSON.parse(content);
    } catch {
      throw new SentriflowConfigError('Invalid JSON syntax in rules file');
    }

    const validationResult = validateJsonRuleFile(jsonData);
    if (!validationResult.valid) {
      const errors = validationResult.errors.map((e) => `  ${e.path}: ${e.message}`).join('\n');
      throw new SentriflowConfigError(`Invalid JSON rules file:\n${errors}`);
    }

    for (const warning of validationResult.warnings) {
      console.warn(`[JSON Rules] Warning: ${warning.path}: ${warning.message}`);
    }

    const ruleFile = jsonData as JsonRuleFile;
    const compiledRules = compileJsonRules(ruleFile.rules);

    if (compiledRules.length === 0 && ruleFile.rules.length > 0) {
      throw new SentriflowConfigError('No valid rules compiled from JSON file');
    }

    return compiledRules;
  }, 'JSON rules');
}

export interface ResolveOptions {
  /** Path to config file (overrides auto-detection) */
  configPath?: string;

  /** Skip config file loading */
  noConfig?: boolean;

  /** Additional rules file path (legacy) */
  rulesPath?: string;

  /** Path(s) to rule pack(s): plain JS/TS modules, or formats a plugin loader handles */
  packPaths?: string | string[];

  /** Pack loaders registered by CLI plugins (see src/plugins.ts) */
  packLoaders?: readonly PackLoaderPlugin[];

  /** Parsed CLI options, handed to plugin pack loaders */
  pluginOptions?: Readonly<Record<string, unknown>>;

  /**
   * Fail immediately if any pack cannot be loaded.
   * @deprecated Explicit packs always fail closed now; kept so existing
   * invocations keep working. Ignored unless set to `false`, which restores
   * the legacy warn-and-continue behaviour for programmatic callers.
   */
  strictPacks?: boolean;

  /** Path(s) to JSON rules file(s) */
  jsonRulesPaths?: string | string[];

  /** Rule IDs to disable (CLI override) */
  disableIds?: string[];

  /** Vendor ID for filtering rules */
  vendorId?: string;

  /** Working directory for config file search */
  cwd?: string;

  /** SEC-011: Allowed base directories for file path validation */
  allowedBaseDirs?: string[];
}

// Re-export from core for backward compatibility
export { ruleAppliesToVendor };

/**
 * Check if a default rule should be disabled based on pack disable configs.
 */
function isDefaultRuleDisabled(
  ruleId: string,
  vendorId: string | undefined,
  packs: RulePack[],
  legacyDisableIds: Set<string>
): boolean {
  if (legacyDisableIds.has(ruleId)) return true;

  for (const pack of packs) {
    if (!pack.disables) continue;
    if (pack.disables.all) return true;
    if (pack.disables.rules?.includes(ruleId)) return true;
    if (vendorId && pack.disables.vendors?.includes(vendorId as RuleVendor))
      return true;
  }

  return false;
}

/**
 * Load a rule pack from a file.
 * Uses generic loader with path validation and structure checking.
 *
 * @param packPath - Path to the rule pack file
 * @param baseDirs - SEC-011: Optional allowed base directories
 */
export async function loadRulePackFile(
  packPath: string,
  baseDirs?: string[]
): Promise<RulePack> {
  return loadAndValidate<RulePack>({
    path: packPath,
    baseDirs,
    pathValidator: validateConfigPath,
    loader: async (p) => {
      const m = await import(p);
      return m.default ?? m;
    },
    validator: isValidRulePack,
    errorContext: 'rule pack',
  });
}

/**
 * User-facing message for a pack load failure, without absolute paths or stack frames.
 */
export function describePackError(error: unknown): string {
  return describeLoadError(error, 'Pack load failed');
}

/** A run's rule sources: its config file, and every pack and rules file it names, as packs. */
interface LoadedRuleSources {
  config: SentriflowConfig;
  packs: RulePack[];
}

/**
 * Loaded sources by options object, so resolveRules and resolveKnownRuleIds
 * called with the same object load each config, pack and rules file once
 * (and print their notices once). The first load of an object is kept for
 * as long as the object lives, a failed load included: changing its fields
 * or the files on disk afterwards has no effect. Pass a new object to load
 * again.
 */
const loadedSources = new WeakMap<ResolveOptions, Promise<LoadedRuleSources>>();

function ruleSourcesFor(options: ResolveOptions): Promise<LoadedRuleSources> {
  let sources = loadedSources.get(options);
  if (sources === undefined) {
    sources = loadRuleSources(options);
    loadedSources.set(options, sources);
  }
  return sources;
}

/**
 * Upper-case ids of every rule the run can load: every built-in rule of every
 * vendor (JSON rules included) and the rules of every pack, rules file and
 * JSON rules file the options name, before vendor filtering and before any
 * disable list. An inline directive naming another id suppresses nothing.
 * Called with the same options object as resolveRules, it loads nothing again.
 */
export async function resolveKnownRuleIds(options: ResolveOptions = {}): Promise<Set<string>> {
  const { packs } = await ruleSourcesFor(options);
  const ids = new Set<string>();
  for (const rule of defaultRules) ids.add(rule.id.toUpperCase());
  for (const pack of packs) for (const rule of pack.rules) ids.add(rule.id.toUpperCase());
  return ids;
}

/**
 * Resolve final rule set from config file + CLI options + rule packs.
 *
 * Priority order (higher number wins):
 * 1. Default rules (priority 0)
 * 2. Config file legacy rules (priority 50)
 * 3. Config file rule packs (their own priority)
 * 4. CLI --rules file (priority 50)
 * 5. Config file JSON rules (priority 75)
 * 6. CLI --json-rules file(s) (priority 100+)
 * 7. CLI --pack file(s), priority by loader:
 *    - Plain JS/TS packs (priority 100 + index)
 *    - Packs loaded by a plugin (loader basePriority, default 300, + index)
 *    Other pack files that no plugin loader claims are rejected.
 *
 * Disables are collected from all packs and applied to default rules.
 */
export async function resolveRules(
  options: ResolveOptions = {}
): Promise<IRule[]> {
  const { disableIds = [], vendorId } = options;
  const { config, packs: allPacks } = await ruleSourcesFor(options);

  // Collect legacy disabled IDs
  const legacyDisabledIds = new Set<string>([
    ...(config.disable ?? []),
    ...disableIds,
  ]);

  // Build rule map with priority tracking
  const ruleMap = new Map<string, { rule: IRule; priority: number }>();

  // 1. Add default rules (priority 0) - filtered by vendor and disables
  if (config.includeDefaults !== false) {
    const defaults = vendorId ? getRulesByVendor(vendorId) : defaultRules;
    for (const rule of defaults) {
      if (
        !isDefaultRuleDisabled(rule.id, vendorId, allPacks, legacyDisabledIds)
      ) {
        ruleMap.set(rule.id, { rule, priority: 0 });
      }
    }
  }

  // 2. Process rule packs sorted by priority (ascending, so higher priority wins)
  const sortedPacks = [...allPacks].sort((a, b) => a.priority - b.priority);

  for (const pack of sortedPacks) {
    for (const rule of pack.rules) {
      // Filter by vendor if specified
      if (vendorId && !ruleAppliesToVendor(rule, vendorId)) {
        continue;
      }

      const existing = ruleMap.get(rule.id);
      if (!existing || pack.priority >= existing.priority) {
        ruleMap.set(rule.id, { rule, priority: pack.priority });
      }
    }
  }

  return Array.from(ruleMap.values()).map((entry) => entry.rule);
}

/**
 * Loads the config file and every pack, rules file and JSON rules file the
 * options name (see resolveRules for their priorities).
 */
async function loadRuleSources(options: ResolveOptions): Promise<LoadedRuleSources> {
  const {
    configPath,
    noConfig = false,
    rulesPath,
    packPaths,
    packLoaders = [],
    pluginOptions = {},
    strictPacks = true, // Explicit packs fail closed (--strict-packs is a deprecated no-op)
    jsonRulesPaths,
    cwd = process.cwd(),
    allowedBaseDirs, // SEC-011: Allowed base directories for file path validation
  } = options;

  // Normalize pack paths to array
  const packPathsArray = packPaths
    ? Array.isArray(packPaths)
      ? packPaths
      : [packPaths]
    : [];

  // Normalize JSON rules paths to array
  const jsonPathsArray = jsonRulesPaths
    ? Array.isArray(jsonRulesPaths)
      ? jsonRulesPaths
      : [jsonRulesPaths]
    : [];

  let config: SentriflowConfig = { includeDefaults: true };

  // Load config file (unless --no-config)
  if (!noConfig) {
    const foundConfigPath = configPath ?? findConfigFile(cwd);
    if (foundConfigPath) {
      if (!configPath) {
        // ADR 0008: always tell the user an auto-discovered config (code) was loaded
        console.error(`Using config: ${foundConfigPath}`);
      }
      config = await loadConfigFile(foundConfigPath, allowedBaseDirs);
    }
  }

  // Collect all rule packs
  const allPacks: RulePack[] = [];

  // Add config file rule packs
  if (config.rulePacks) {
    allPacks.push(...config.rulePacks);
  }

  // Add legacy config rules as a pack (priority 50)
  if (config.rules && config.rules.length > 0) {
    allPacks.push({
      name: '_config_legacy',
      version: '1.0.0',
      publisher: 'Config File',
      priority: 50,
      rules: config.rules,
    });
  }

  // Add CLI --rules file as a pack (priority 50)
  if (rulesPath) {
    const externalRules = await loadExternalRules(rulesPath, allowedBaseDirs);
    if (externalRules.length > 0) {
      allPacks.push({
        name: '_cli_rules',
        version: '1.0.0',
        publisher: 'CLI',
        priority: 50,
        rules: externalRules,
      });
    }
  }

  // Add JSON rules from config file (priority 75)
  if (config.jsonRules && config.jsonRules.length > 0) {
    for (const jsonPath of config.jsonRules) {
      const jsonRules = await loadJsonRulesOrFail(jsonPath, allowedBaseDirs);
      if (jsonRules.length > 0) {
        allPacks.push({
          name: `_config_json_${jsonPath}`,
          version: '1.0.0',
          publisher: 'Config File (JSON)',
          priority: 75,
          rules: jsonRules,
        });
      }
    }
  }

  // Add CLI --json-rules file(s) (priority 100)
  if (jsonPathsArray.length > 0) {
    for (let i = 0; i < jsonPathsArray.length; i++) {
      const jsonPath = jsonPathsArray[i];
      if (!jsonPath) continue;

      const jsonRules = await loadJsonRulesOrFail(jsonPath, allowedBaseDirs);
      if (jsonRules.length > 0) {
        allPacks.push({
          name: `_cli_json_${i}`,
          version: '1.0.0',
          publisher: 'CLI (JSON)',
          priority: 100 + i, // CLI JSON rules have higher priority than config JSON rules
          rules: jsonRules,
        });
      }
    }
  }

  // --pack files: plugin loaders first, then plain JS/TS modules.
  // Any other format needs a plugin loader.
  if (packPathsArray.length > 0) {
    // Track loading statistics
    let loadedCount = 0;
    let totalRules = 0;
    const failedPacks: string[] = [];

    for (let i = 0; i < packPathsArray.length; i++) {
      const packPath = packPathsArray[i];
      if (packPath === undefined) continue;

      try {
        // Validate path is within allowed directories
        const validation = validatePackPath(packPath, allowedBaseDirs);
        if (!validation.valid || !validation.canonicalPath) {
          throw new SentriflowConfigError(validation.error ?? 'Invalid pack path');
        }
        const canonicalPath = validation.canonicalPath;

        const header = await readPackHeader(canonicalPath, PACK_HEADER_BYTES);
        const pluginLoader = packLoaders.find((l) => l.canLoad(canonicalPath, header));

        let loadedPack: RulePack;
        if (pluginLoader) {
          const pack: unknown = await pluginLoader.load(canonicalPath, {
            options: pluginOptions,
          });
          if (!isValidRulePack(pack)) {
            throw new SentriflowConfigError(
              `Plugin loader '${pluginLoader.name}' returned an invalid rule pack`
            );
          }
          loadedPack = pack;
          loadedPack.priority =
            (pluginLoader.basePriority ?? DEFAULT_PLUGIN_PACK_PRIORITY) + i;
        } else if (!isPlainPackFile(canonicalPath)) {
          // A usage error, not a load failure: fatal even for programmatic strictPacks: false
          throw new UnsupportedPackFormatError(canonicalPath);
        } else {
          loadedPack = await loadRulePackFile(canonicalPath, allowedBaseDirs);
          loadedPack.priority = PLAIN_PACK_PRIORITY + i;
        }

        allPacks.push(loadedPack);
        loadedCount++;
        totalRules += loadedPack.rules.length;
      } catch (error) {
        if (error instanceof UnsupportedPackFormatError) throw error;

        const errorMsg = describePackError(error);
        if (strictPacks) {
          throw new SentriflowConfigError(
            `Failed to load pack '${packPath}': ${errorMsg}`
          );
        }
        console.error(`Warning: Failed to load pack: ${errorMsg}`);
        console.error(`Warning: Skipping pack: ${packPath}`);
        failedPacks.push(packPath);
      }
    }

    // Display summary of loaded packs
    if (packPathsArray.length > 0) {
      const successMsg = `Packs: ${loadedCount} of ${packPathsArray.length} loaded (${totalRules} rules)`;
      if (failedPacks.length > 0) {
        console.error(`${successMsg}, ${failedPacks.length} failed`);
      } else if (loadedCount > 0) {
        console.error(successMsg);
      }
    }
  }

  return { config, packs: allPacks };
}
