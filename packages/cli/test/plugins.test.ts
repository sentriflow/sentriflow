import { describe, expect, test } from 'bun:test';
import { Command } from 'commander';
import { pathToFileURL } from 'url';
import { resolve } from 'path';
import {
  loadPlugins,
  PluginLoadError,
  pluginSpecifiersFromEnv,
  pluginRequestsFromEnv,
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

describe('pluginRequestsFromEnv', () => {
  test('keeps each entry as given for messages', () => {
    const cwd = '/work';
    expect(
      pluginRequestsFromEnv({ [PLUGINS_ENV_VAR]: '@acme/plugin, ./local.mjs' }, cwd)
    ).toEqual([
      { specifier: '@acme/plugin', label: '@acme/plugin' },
      { specifier: pathToFileURL(resolve(cwd, './local.mjs')).href, label: './local.mjs' },
    ]);
  });
});

describe('plugin load errors do not print absolute paths (review 0.8.0)', () => {
  const failWith = (message: string) => async () => {
    throw new Error(message);
  };

  test('a relative plugin is named as given; paths in the reason are reduced to file names', async () => {
    const err = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      requestedModules: [{ specifier: 'file:///home/alice/work/plug/p.mjs', label: './plug/p.mjs' }],
      importer: failWith(
        "Cannot find module '/home/alice/work/plug/p.mjs' imported from /opt/sentriflow/cli/src/plugins.ts\n    at resolve (/opt/sentriflow/x.js:1:2)"
      ),
    }).catch((e: unknown) => e);
    expect((err as PluginLoadError).message).toBe(
      "Failed to load plugin './plug/p.mjs': Cannot find module 'p.mjs' imported from plugins.ts"
    );
  });

  test('absolute plugin paths and file URLs are reduced to file names, inline frames dropped', async () => {
    const err = await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      requestedModules: ['file:///home/alice/plug/bad.mjs'],
      importer: failWith('boom at /home/secret/path/x.js:1:2 (see file:///home/alice/plug/bad.mjs)'),
    }).catch((e: unknown) => e);
    expect((err as PluginLoadError).message).toBe(
      "Failed to load plugin 'bad.mjs': boom (see bad.mjs)"
    );
    expect((err as PluginLoadError).specifier).toBe('file:///home/alice/plug/bad.mjs');
  });
});

describe('loadPlugins', () => {
  test('no plugin is imported when none is requested', async () => {
    const tried: string[] = [];
    const program = new Command();
    const loaders = await loadPlugins(program, {
      cliVersion: '1.2.3',
      importer: async (s) => {
        tried.push(s);
        return {};
      },
    });
    expect(tried).toEqual([]);
    expect(loaders).toEqual([]);
    expect(program.commands).toEqual([]);
  });

  test('an unset plugin variable requests no plugins', async () => {
    const tried: string[] = [];
    await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      requestedModules: pluginRequestsFromEnv({}),
      importer: async (s) => {
        tried.push(s);
        return {};
      },
    });
    expect(tried).toEqual([]);
  });

  test('requested plugins are imported in the order given', async () => {
    const tried: string[] = [];
    await loadPlugins(new Command(), {
      cliVersion: '1.2.3',
      requestedModules: ['plugin-a', 'plugin-b'],
      importer: async (s) => {
        tried.push(s);
        return {};
      },
    });
    expect(tried).toEqual(['plugin-a', 'plugin-b']);
  });

  test('registerCommands receives the program, version and pack-loader registry', async () => {
    const program = new Command();
    let seen: PluginContext | undefined;
    const loaders = await loadPlugins(program, {
      cliVersion: '1.2.3',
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

  test('a requested plugin whose own import is missing rejects', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        requestedModules: ['needs-a-dependency'],
        importer: async () => {
          throw notFound('some-dependency-of-the-plugin');
        },
      })
    ).rejects.toThrow(PluginLoadError);
  });

  test('a requested plugin that throws on load rejects', async () => {
    await expect(
      loadPlugins(new Command(), {
        cliVersion: '1.2.3',
        requestedModules: ['throws-on-load'],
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
          requestedModules: ['odd'],
        importer: async () => ({ registerCommands: 'nope' }),
      })
    ).rejects.toThrow('does not look like a SentriFlow CLI plugin');
  });
});
