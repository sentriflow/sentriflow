/**
 * CLI plugin hook.
 *
 * The open CLI has no knowledge of encrypted rule packs, licences or cloud
 * services (decision 0004). Anything like that lives in a plugin: an ES module
 * the CLI imports at start-up, before it parses the command line.
 *
 * ## Which plugins are loaded
 *
 * 1. `@sentriflow/licensing/cli`, if it is installed. A missing module is
 *    skipped silently, so the CLI works the same without it.
 * 2. Every entry of the `SENTRIFLOW_PLUGINS` environment variable, a
 *    comma-separated list of package names or file paths (relative paths are
 *    resolved against the working directory). A listed plugin that fails to
 *    load stops the run with exit code 2 ({@link PluginLoadError}); so does
 *    `@sentriflow/licensing/cli` when it is installed but throws on load.
 *
 * Plugins are trusted code with the same access as the CLI itself, exactly
 * like config files and JS/TS rule packs.
 *
 * ## What a plugin exports
 *
 * ```ts
 * export function registerCommands(program: Command, context: PluginContext): void | Promise<void>;
 * ```
 *
 * - `program` is the root commander `Command`. A plugin may add subcommands
 *   (`program.command('activate')`) and root options
 *   (`program.option('--license-key <key>')`).
 * - `context.cliVersion` is the CLI version string.
 * - `context.registerPackLoader(loader)` registers a {@link PackLoaderPlugin}
 *   that handles `--pack` files the CLI cannot read itself.
 *
 * ## How `--pack` files are resolved
 *
 * For each `--pack <path>` the CLI validates the path, reads the first bytes
 * and asks each registered loader, in registration order, `canLoad(path,
 * header)`. The first loader that answers `true` loads the file; the pack it
 * returns must pass `isValidRulePack`. Its priority is `basePriority`
 * (default 300) plus the file's position in the `--pack` list.
 *
 * If no loader claims the file:
 * - an encrypted pack (`.grx2`/`.grpx` extension or `GRX2`/`GRPX` magic bytes)
 *   is rejected with "unsupported pack format" and the CLI exits with code 2;
 * - anything else is imported as a plain JS/TS rule pack module (priority
 *   100 plus position).
 *
 * @module plugins
 */
import { resolve, isAbsolute } from 'path';
import { fileURLToPath, pathToFileURL } from 'url';
import type { Command } from 'commander';
import type { RulePack } from '@sentriflow/core';
import { describeLoadError, redactPath } from './errorText';

/** Context passed to a plugin's pack loader. */
export interface PackLoadContext {
  /**
   * Parsed root command options, including any options the plugin added
   * with `program.option()` (commander camel-cases them: `--license-key`
   * becomes `licenseKey`).
   */
  readonly options: Readonly<Record<string, unknown>>;
}

/** A pack loader contributed by a plugin. */
export interface PackLoaderPlugin {
  /** Short name used in messages. */
  readonly name: string;
  /**
   * Whether this loader handles the file.
   *
   * @param filePath - Canonical absolute path of the pack file
   * @param header - Up to the first {@link PACK_HEADER_BYTES} bytes of the file
   */
  canLoad(filePath: string, header: Uint8Array): boolean;
  /** Load the pack. Throw an `Error` with a user-facing message on failure. */
  load(filePath: string, context: PackLoadContext): Promise<RulePack>;
  /** Base priority for packs from this loader (default 300). */
  readonly basePriority?: number;
}

/** Context passed to a plugin's `registerCommands`. */
export interface PluginContext {
  /** CLI version string. */
  readonly cliVersion: string;
  /** Register a loader for pack formats the CLI does not read itself. */
  registerPackLoader(loader: PackLoaderPlugin): void;
}

/** Shape of a plugin module. */
export interface SentriflowCliPlugin {
  registerCommands?: (program: Command, context: PluginContext) => void | Promise<void>;
}

/** Number of leading bytes handed to `canLoad`. */
export const PACK_HEADER_BYTES = 16;

/** Default base priority for packs loaded by a plugin. */
export const DEFAULT_PLUGIN_PACK_PRIORITY = 300;

/** Plugins tried on every run; a missing module is skipped silently. */
export const DEFAULT_PLUGIN_MODULES: readonly string[] = ['@sentriflow/licensing/cli'];

/** Environment variable listing extra plugins (comma-separated). */
export const PLUGINS_ENV_VAR = 'SENTRIFLOW_PLUGINS';

/** A plugin to import, and how messages name it. */
export interface PluginRequest {
  /** Module specifier passed to `import()` (a package name or a file URL). */
  specifier: string;
  /** The entry as the user wrote it (paths are not resolved). */
  label: string;
}

/**
 * Parse the plugin list from the environment.
 * Path-like entries (absolute, or starting with `.`) are resolved to file URLs;
 * each request keeps the entry as written for messages.
 */
export function pluginRequestsFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  cwd: string = process.cwd()
): PluginRequest[] {
  const raw = env[PLUGINS_ENV_VAR];
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map((s) => ({
      specifier: isAbsolute(s) || s.startsWith('.') ? pathToFileURL(resolve(cwd, s)).href : s,
      label: s,
    }));
}

/** The module specifiers of {@link pluginRequestsFromEnv}. */
export function pluginSpecifiersFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  cwd: string = process.cwd()
): string[] {
  return pluginRequestsFromEnv(env, cwd).map((r) => r.specifier);
}

/** How messages name a plugin: as written, with absolute paths reduced to file names. */
function pluginLabel(request: string | PluginRequest): string {
  if (typeof request !== 'string') return redactPath(request.label);
  if (!request.startsWith('file:')) return redactPath(request);
  try {
    return redactPath(fileURLToPath(request));
  } catch {
    return redactPath(request);
  }
}

function isModuleNotFound(error: unknown, specifier: string): boolean {
  if (!(error instanceof Error)) return false;
  const code = (error as NodeJS.ErrnoException).code;
  const notFound =
    code === 'ERR_MODULE_NOT_FOUND' ||
    code === 'MODULE_NOT_FOUND' ||
    error.message.includes('Cannot find module') ||
    error.message.includes('Cannot find package');
  // Only "the plugin itself is absent", not "the plugin failed to import something"
  return notFound && error.message.includes(specifier.split('/').slice(0, 2).join('/'));
}

function isPluginModule(value: unknown): value is SentriflowCliPlugin {
  if (typeof value !== 'object' || value === null) return false;
  const register = (value as Record<string, unknown>).registerCommands;
  return register === undefined || typeof register === 'function';
}

export interface LoadPluginsOptions {
  cliVersion: string;
  /** Plugins whose absence is silent (default {@link DEFAULT_PLUGIN_MODULES}). */
  optionalModules?: readonly string[];
  /**
   * Plugins the user asked for; any load failure rejects with {@link PluginLoadError}.
   * A {@link PluginRequest} names the plugin in messages as the user wrote it.
   */
  requestedModules?: readonly (string | PluginRequest)[];
  /** Module importer (injectable for tests). */
  importer?: (specifier: string) => Promise<unknown>;
}

/**
 * A plugin that is installed or was requested but cannot be loaded. Continuing
 * without it would silently drop the commands or pack formats it provides.
 * The message names the plugin as the user wrote it and, like pack errors,
 * shows no absolute paths or stack frames.
 */
export class PluginLoadError extends Error {
  constructor(
    public readonly specifier: string,
    reason: string,
    label: string = pluginLabel(specifier)
  ) {
    super(`Failed to load plugin '${label}': ${reason}`);
    this.name = 'PluginLoadError';
  }
}

/**
 * Import plugins and let them register commands and pack loaders.
 *
 * @returns The pack loaders the plugins registered, in registration order.
 */
export async function loadPlugins(
  program: Command,
  options: LoadPluginsOptions
): Promise<PackLoaderPlugin[]> {
  const {
    cliVersion,
    optionalModules = DEFAULT_PLUGIN_MODULES,
    requestedModules = [],
    importer = (specifier: string) => import(/* @vite-ignore */ specifier),
  } = options;

  const loaders: PackLoaderPlugin[] = [];
  const context: PluginContext = {
    cliVersion,
    registerPackLoader(loader: PackLoaderPlugin): void {
      if (
        typeof loader !== 'object' ||
        loader === null ||
        typeof loader.name !== 'string' ||
        typeof loader.canLoad !== 'function' ||
        typeof loader.load !== 'function'
      ) {
        throw new TypeError('registerPackLoader: loader needs name, canLoad and load');
      }
      loaders.push(loader);
    },
  };

  const entries: Array<{ specifier: string; label: string; optional: boolean }> = [
    ...optionalModules.map((specifier) => ({
      specifier,
      label: pluginLabel(specifier),
      optional: true,
    })),
    ...requestedModules.map((request) => ({
      specifier: typeof request === 'string' ? request : request.specifier,
      label: pluginLabel(request),
      optional: false,
    })),
  ];

  for (const { specifier, label, optional } of entries) {
    try {
      const mod = await importer(specifier);
      if (!isPluginModule(mod)) {
        throw new Error('module does not look like a SentriFlow CLI plugin');
      }
      await mod.registerCommands?.(program, context);
    } catch (error) {
      if (optional && isModuleNotFound(error, specifier)) continue;
      const message = describeLoadError(error, String(error));
      throw new PluginLoadError(specifier, message, label);
    }
  }

  return loaders;
}
