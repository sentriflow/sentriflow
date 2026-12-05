// `sentriflow version`: the CLI, core engine and Node.js versions and the number of built-in rules.
// `-V` / `--version` stay the bare number (commander's own option).

import type { Command } from 'commander';

export interface VersionInfo {
  cli: string;
  core: string;
  builtInRules: number;
  node: string;
  bun?: string;
}

/** Node.js version, plus the Bun version when running under Bun (Bun reports a Node.js compatibility version). */
export function runtimeVersions(versions: NodeJS.ProcessVersions = process.versions): { node: string; bun?: string } {
  const bun: unknown = (versions as Record<string, unknown>)['bun'];
  return typeof bun === 'string' ? { node: versions.node, bun } : { node: versions.node };
}

const LABEL_WIDTH = 18;

/** Four lines, labels padded to 18 characters, ending with a newline. */
export function formatVersionInfo(info: VersionInfo): string {
  const node = info.bun === undefined ? info.node : `${info.node} (Bun ${info.bun})`;
  return (
    [
      ['SentriFlow CLI', info.cli],
      ['@sentriflow/core', info.core],
      ['Built-in rules', String(info.builtInRules)],
      ['Node.js', node],
    ]
      .map(([label, value]) => `${(label ?? '').padEnd(LABEL_WIDTH)}${value ?? ''}`)
      .join('\n') + '\n'
  );
}

export const VENDOR_HINT =
  'Hint: -v is short for --vendor. To print the version, use -V, --version or "sentriflow version".';

/** Adds the hint to commander's "-v without a value" error; any other text passes through unchanged. */
export function withVendorHint(message: string): string {
  return message.includes("option '-v, --vendor <vendor>' argument missing")
    ? `${message}${VENDOR_HINT}\n`
    : message;
}

export function registerVersionCommand(program: Command, info: () => VersionInfo): void {
  program
    .command('version')
    .description('Print the CLI, core engine and Node.js versions and the number of built-in rules')
    .action(() => {
      process.stdout.write(formatVersionInfo(info()));
    });
}
