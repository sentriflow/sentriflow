// `sentriflow sanitize <file>`: prints a config with secrets and identity replaced by stable
// placeholders. The text goes to stdout byte for byte as `sanitizeConfig` returns it; the
// report goes to stderr. Neither the report nor any error holds a value from the input.

import type { Command } from 'commander';
import { readFile } from 'fs/promises';
import { basename } from 'path';
import {
  MAX_CONFIG_SIZE,
  SANITIZE_CATEGORIES,
  SanitizeError,
  getAvailableVendors,
  isValidVendor,
  sanitizeConfig,
} from '@sentriflow/core';
import type { SanitizeNotice, SanitizeReport } from '@sentriflow/core';
import { redactPaths } from './errorText';
import { readStdin, validateStdinArgument } from './loaders/stdin';
import { exitAfterOutput, stderr, stdout } from './output';
import { VENDOR_HINT } from './versionInfo';
import { validateInputFilePath } from './security/pathValidator';

const NOTICE_TEXT: Record<SanitizeNotice, string> = {
  'vendor-unknown':
    "The platform was not detected, so every platform's statements were checked. Pass -v <vendor> for a closer result.",
  'parse-failed': 'The config could not be parsed; it was sanitised line by line.',
  'ipv4-slots-exhausted': 'More than 515 public networks: some now share a documentation network.',
};

const KEPT_LINE =
  'Kept: private, loopback, link-local and documentation addresses, public NTP pools and DNS resolvers, AS numbers, and names of interfaces, VLANs and policies.';
const WARNING_LINE = 'A sanitiser can miss a secret it does not know. Read the output before you share it.';

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The report text: counts and notices only, never a value from the input. Ends with a newline. */
export function formatSanitizeReport(report: SanitizeReport, file: string): string {
  const platform = report.vendor ? report.vendor.name : 'platform not detected';
  const lines = [`Sanitised ${file} (${platform}): ${report.replacedLines} of ${report.lines} lines changed`];
  for (const category of SANITIZE_CATEGORIES) {
    const count = report.counts[category];
    if (count.values === 0 && count.replacements === 0) continue;
    const values = plural(count.values, 'value', 'values').split(' ');
    const places = plural(count.replacements, 'place', 'places').split(' ');
    lines.push(
      `  ${category.padEnd(16)}${(values[0] ?? '').padStart(3)} ${(values[1] ?? '').padEnd(6)}  ${(places[0] ?? '').padStart(2)} ${places[1] ?? ''}`
    );
  }
  for (const notice of report.notices) lines.push(NOTICE_TEXT[notice]);
  lines.push(KEPT_LINE, WARNING_LINE);
  return `${lines.join('\n')}\n`;
}

/** The notices alone, one line each (empty when there are none). They print even under --quiet. */
export function formatSanitizeNotices(report: SanitizeReport): string {
  return report.notices.map((notice) => `${NOTICE_TEXT[notice]}\n`).join('');
}

interface SanitizeFlags {
  keepText?: boolean;
  quiet?: boolean;
  vendor?: string;
  allowExternal?: boolean;
}

async function fail(message: string): Promise<never> {
  await stderr().write(`Error: ${message}\n`);
  return exitAfterOutput(2);
}

async function runSanitize(file: string, flags: SanitizeFlags): Promise<void> {
  const vendor = flags.vendor ?? 'auto';
  if (vendor !== 'auto' && !isValidVendor(vendor)) {
    await stderr().write(`Error: Unknown vendor '${vendor}'\nAvailable vendors: ${getAvailableVendors().join(', ')}, auto\n${VENDOR_HINT}\n`);
    return exitAfterOutput(2);
  }

  let content: string;
  let label: string;
  if (file === '-') {
    const stdinValidation = validateStdinArgument([file], false);
    if (!stdinValidation.valid) return fail(stdinValidation.error ?? 'Invalid stdin argument');
    const result = await readStdin();
    if (!result.success || result.content === undefined) return fail(result.error ?? 'No input received from stdin');
    content = result.content;
    label = '<stdin>';
  } else {
    // The same checks as a scanned file: the working directory boundary unless --allow-external.
    const allowedBaseDirs = flags.allowExternal ? undefined : [process.cwd()];
    const validation = validateInputFilePath(file, MAX_CONFIG_SIZE, allowedBaseDirs);
    if (!validation.valid || !validation.canonicalPath) {
      return fail(`${redactPaths(validation.error ?? 'Invalid file path')}`);
    }
    try {
      content = await readFile(validation.canonicalPath, 'utf8');
    } catch {
      return fail(`Cannot read ${basename(file)}`);
    }
    if (content.length > MAX_CONFIG_SIZE) return fail(`${basename(file)} exceeds maximum size`);
    label = basename(file);
  }

  let result: ReturnType<typeof sanitizeConfig>;
  try {
    result = sanitizeConfig(content, { vendorId: vendor, keepText: flags.keepText === true });
  } catch (error) {
    // SanitizeError messages never hold an input value; anything else is reported without detail.
    return fail(error instanceof SanitizeError ? error.message : 'The config could not be sanitised');
  }

  await stdout().write(result.text);
  // --quiet drops the report only; the notices say the result may be weaker, so they always print.
  await stderr().write(flags.quiet ? formatSanitizeNotices(result.report) : formatSanitizeReport(result.report, label));
  return exitAfterOutput(0);
}

/** Registers `sanitize` on the root command. Root options (-v, --allow-external, -q) are read as globals. */
export function registerSanitizeCommand(program: Command): void {
  program
    .command('sanitize')
    .description('Print a config with secrets and identity replaced, and a report by category on stderr')
    .argument('<file>', 'Configuration file, or - for stdin')
    .option('--keep-text', 'Keep descriptions, remarks, comments and banners')
    .option('-q, --quiet', 'Do not print the report (notices and errors still print)')
    .action(async (file: string, _options: unknown, command: Command) => {
      // commander gives root options to the root command wherever they stand on the line.
      await runSanitize(file, command.optsWithGlobals<SanitizeFlags>());
    });
}
