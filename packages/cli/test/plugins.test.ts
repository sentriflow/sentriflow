import { describe, expect, test } from 'bun:test';
import { Command } from 'commander';
import { pathToFileURL } from 'url';
import { resolve } from 'path';
import {
  loadPlugins,
  PluginLoadError,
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
    const loaders = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      importer: async (s) => {
        tried.push(s);
        throw notFound(s);
      },
    });
    expect(tried).toEqual([...DEFAULT_PLUGIN_MODULES]);
    expect(loaders).toEqual([]);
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

  test('a requested plugin that is missing rejects with the error', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        optionalModules: [],
        requestedModules: ['missing'],
        importer: async (s) => {
          throw notFound(s);
        },
      })
    ).rejects.toThrow(
      "Failed to load plugin 'missing': Cannot find package 'missing' imported from /x"
    );
  });

  test('a requested plugin that throws while registering rejects', async () => {
    const err = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      optionalModules: [],
      requestedModules: ['broken'],
      importer: async () => ({
        registerCommands() {
          throw new Error('boom');
        },
      }),
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PluginLoadError);
    expect((err as PluginLoadError).message).toBe("Failed to load plugin 'broken': boom");
  });

  test('a default plugin that is installed but broken rejects', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        importer: async () => {
          throw notFound('some-dependency-of-the-plugin');
        },
      })
    ).rejects.toThrow(PluginLoadError);
  });

  test('a default plugin that throws on load rejects', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        importer: async () => {
          throw new Error('syntax error in plugin');
        },
      })
    ).rejects.toThrow('syntax error in plugin');
  });

  test('invalid pack loaders are rejected', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        optionalModules: [],
        requestedModules: ['bad'],
        importer: async () => ({
          registerCommands(_p: Command, ctx: PluginContext) {
            ctx.registerPackLoader({ name: 'bad' } as unknown as PackLoaderPlugin);
          },
        }),
      })
    ).rejects.toThrow('registerPackLoader: loader needs name, canLoad and load');
  });

  test('a module without a plugin shape is rejected', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        optionalModules: [],
        requestedModules: ['odd'],
        importer: async () => ({ registerCommands: 'nope' }),
      })
    ).rejects.toThrow('does not look like a SentriFlow CLI plugin');
  });
});
