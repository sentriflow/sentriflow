/**
 * Test fixture: a minimal SentriFlow CLI plugin.
 *
 * Loaded through the CLI plugin hook (SENTRIFLOW_PLUGINS) by
 * test/plugin-hook.e2e.test.ts. It exercises every part of the plugin
 * contract documented in src/plugins.ts:
 *  - adds a root option (--fake-token) and a subcommand (fake-hello),
 *  - registers a pack loader for the made-up ".fakepack" extension whose
 *    pack contributes one rule (FAKE-001).
 *
 * A .fakepack file holds a single line: the command prefix FAKE-001 flags.
 */
import { readFile } from 'node:fs/promises';

export function registerCommands(program, context) {
  program.option('--fake-token <token>', 'Token passed to the fake pack loader (test plugin)');

  program
    .command('fake-hello')
    .description('Say hello from the test plugin')
    .action(() => {
      console.log(`fake plugin loaded by sentriflow ${context.cliVersion}`);
    });

  context.registerPackLoader({
    name: 'fake-pack',
    canLoad: (filePath) => filePath.endsWith('.fakepack'),
    async load(filePath, { options }) {
      const prefix = (await readFile(filePath, 'utf8')).trim();
      const token = typeof options.fakeToken === 'string' ? options.fakeToken : 'none';
      return {
        name: 'fake-pack',
        version: '1.0.0',
        publisher: 'SentriFlow tests',
        priority: 0,
        rules: [
          {
            id: 'FAKE-001',
            selector: prefix,
            metadata: { level: 'error', obu: 'tests', owner: 'tests', description: 'Flagged by the fake plugin' },
            check: (node) => ({
              passed: false,
              message: `fake plugin flagged "${node.id}" (token=${token})`,
              ruleId: 'FAKE-001',
              nodeId: node.id,
              level: 'error',
              loc: node.loc,
            }),
          },
        ],
      };
    },
  });
}
