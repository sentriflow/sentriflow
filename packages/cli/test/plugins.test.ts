import { describe, expect, test } from 'bun:test';
import { Command } from 'commander';
import { pathToFileURL } from 'url';
import { resolve } from 'path';
import {
  loadPlugins,
  pluginSpecifiersFromEnv,
  DEFAULT_PLUGIN_MODULES,
  PLUGINS_ENV_VAR,
} from '../src/plugins';
import type { PackLoaderPlugin, PluginContext } from '../src/plugins';

function notFound(specifier: string): Error {
  const err = new Error(`Cannot find package '${specifier}' imported from /x`) as NodeJS.ErrnoException;
  err.code = 'ERR_MODULE_NOT_FOUND';
  return err;
}

const loader: PackLoaderPlugin = {
  name: 'x',
  canLoad: () => true,
  load: async () => ({ name: 'x', version: '1', publisher: 'p', priority: 0, rules: [] }),
};

describe('pluginSpecifiersFromEnv', () => {
  test('empty or unset yields no plugins', () => {
    expect(pluginSpecifiersFromEnv({})).toEqual([]);
    expect(pluginSpecifiersFromEnv({ [PLUGINS_ENV_VAR]: ' , ' })).toEqual([]);
  });

  test('package names pass through; paths become file URLs', () => {
    const cwd = '/work';
    expect(
      pluginSpecifiersFromEnv({ [PLUGINS_ENV_VAR]: '@acme/plugin, ./local.mjs,/abs/p.mjs' }, cwd)
    ).toEqual([
      '@acme/plugin',
      pathToFileURL(resolve(cwd, './local.mjs')).href,
      pathToFileURL('/abs/p.mjs').href,
    ]);
  });
});

describe('loadPlugins', () => {
  test('the licensing plugin is tried by default and its absence is silent', async () => {
    const tried: string[] = [];
    const warnings: string[] = [];
    const loaders = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      importer: async (s) => {
        tried.push(s);
        throw notFound(s);
      },
      warn: (m) => warnings.push(m),
    });
    expect(tried).toEqual([...DEFAULT_PLUGIN_MODULES]);
    expect(loaders).toEqual([]);
    expect(warnings).toEqual([]);
  });

  test('registerCommands receives the program, version and pack-loader registry', async () => {
    const program = new Command();
    let seen: PluginContext | undefined;
    const loaders = await loadPlugins(program, {
      cliVersion: '1.2.3',
      optionalModules: [],
      requestedModules: ['plugin-a'],
      importer: async () => ({
        registerCommands(p: Command, ctx: PluginContext) {
          p.command('hello');
          ctx.registerPackLoader(loader);
          seen = ctx;
        },
      }),
    });
    expect(seen?.cliVersion).toBe('1.2.3');
    expect(loaders).toEqual([loader]);
    expect(program.commands.map((c) => c.name())).toEqual(['hello']);
  });

  test('a requested plugin that is missing or throws is reported', async () => {
    const warnings: string[] = [];
    await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      optionalModules: [],
      requestedModules: ['missing', 'broken'],
      importer: async (s) => {
        if (s === 'missing') throw notFound(s);
        return {
          registerCommands() {
            throw new Error('boom');
          },
        };
      },
      warn: (m) => warnings.push(m),
    });
    expect(warnings).toEqual([
      "Warning: Failed to load plugin 'missing': Cannot find package 'missing' imported from /x",
      "Warning: Failed to load plugin 'broken': boom",
    ]);
  });

  test('a default plugin that is installed but broken is reported', async () => {
    const warnings: string[] = [];
    await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      importer: async () => {
        throw notFound('some-dependency-of-the-plugin');
      },
      warn: (m) => warnings.push(m),
    });
    expect(warnings.length).toBe(1);
  });

  test('invalid pack loaders are rejected', async () => {
    const warnings: string[] = [];
    const loaders = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      optionalModules: [],
      requestedModules: ['bad'],
      importer: async () => ({
        registerCommands(_p: Command, ctx: PluginContext) {
          ctx.registerPackLoader({ name: 'bad' } as unknown as PackLoaderPlugin);
        },
      }),
      warn: (m) => warnings.push(m),
    });
    expect(loaders).toEqual([]);
    expect(warnings[0]).toContain('registerPackLoader: loader needs name, canLoad and load');
  });

  test('a module without a plugin shape is reported', async () => {
    const warnings: string[] = [];
    await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      optionalModules: [],
      requestedModules: ['odd'],
      importer: async () => ({ registerCommands: 'nope' }),
      warn: (m) => warnings.push(m),
    });
    expect(warnings[0]).toContain('does not look like a SentriFlow CLI plugin');
  });
});
