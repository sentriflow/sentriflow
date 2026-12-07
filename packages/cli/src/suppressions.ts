// packages/cli/src/suppressions.ts
//
// CLI glue for inline and file-based suppressions. The matching
// logic lives in @sentriflow/core (applied by scan()) so the CLI and the
// VS Code extension agree; this module only finds/reads the suppression file,
// maps paths and counts what was suppressed.

import { existsSync, readFileSync, realpathSync, statSync } from 'fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'path';
import { loadSuppressionFile, SentriflowConfigError, SUPPRESSION_FILE_NAME } from '@sentriflow/core';
import type {
  RuleResult,
  ScanSuppressions,
  SuppressedResult,
  SuppressionFileEntry,
} from '@sentriflow/core';
import { validatePath } from './security/pathValidator';

/** Suppression files larger than this are rejected. */
const MAX_SUPPRESSION_FILE_SIZE = 5 * 1024 * 1024;

/** Loaded suppression state for one CLI run. */
export interface CliSuppressor {
  /** False with --no-suppressions (and in --ast mode). */
  enabled: boolean;
  /** Canonical path of the suppression file in use, if any. */
  path: string | null;
  entries: SuppressionFileEntry[];
  /** Findings suppressed so far in this run, by source. */
  stats: SuppressionStats;
  /**
   * The suppressions `scan()` applies to a file: inline directives and the
   * file's entries of the suppression file, or false when disabled.
   *
   * @param filePath Path of the scanned file (absolute or CWD-relative); omit for stdin.
   */
  scanOptions(filePath?: string): ScanSuppressions | false;
  /** Adds suppressed findings (from this process or a scan worker) to `stats`. */
  count(suppressed: readonly SuppressedResult[]): void;
  /** Reports a scanned file's inline-directive warnings, prefixed with the file (or `<stdin>`). */
  warnDirectives(warnings: readonly string[], filePath?: string): void;
}

export interface SuppressionStats {
  inline: number;
  file: number;
}

export interface LoadCliSuppressionsOptions {
  /**
   * Commander value: undefined (auto-discover), a path (`--suppressions`),
   * or false (`--no-suppressions`).
   */
  option: string | boolean | undefined;
  /** Directory searched for the default suppression file (normally process.cwd()). */
  cwd: string;
  /** SEC-011: allowed base directories for an explicit --suppressions path. */
  allowedBaseDirs?: string[];
  now?: Date;
  /** Receives malformed inline directive warnings (prefixed with the file). */
  onWarning?: (message: string) => void;
  /**
   * Upper-case ids of every rule the run can load (see resolveKnownRuleIds):
   * a directive naming another id is reported through `onWarning`.
   */
  knownRuleIds?: ReadonlySet<string>;
}

/**
 * Finds `.sentriflow-suppressions.json` in the working directory only. Like
 * the config file (ADR 0008), parent directories and the scanned path are
 * never searched, so a file planted in a shared ancestor directory cannot
 * hide findings. Use --suppressions <path> for any other location.
 */
function findSuppressionFile(cwd: string): string | null {
  const candidate = resolve(cwd, SUPPRESSION_FILE_NAME);
  return existsSync(candidate) ? candidate : null;
}

/** Resolves symlinks when possible so paths compare like the validated inputs. */
function canonical(p: string): string {
  try {
    return realpathSync(resolve(p));
  } catch {
    return resolve(p);
  }
}

/**
 * Path of `filePath` relative to `baseDir` with `/` separators, or undefined if
 * outside. Only the platform separator becomes `/`: on POSIX a backslash is
 * part of a name, which an escaped entry (`a\\b.cfg`) matches. A name that
 * starts with two dots (`..lab`) is inside.
 */
function relativeTo(baseDir: string, filePath: string): string | undefined {
  const rel = relative(baseDir, canonical(filePath));
  if (rel === '' || /^\.\.(?:[\\/]|$)/.test(rel) || isAbsolute(rel)) return undefined;
  return rel.split(sep).join('/');
}

function countInto(stats: SuppressionStats, suppressed: readonly SuppressedResult[]): void {
  for (const s of suppressed) {
    if (s.suppression.source === 'inline') stats.inline++;
    else stats.file++;
  }
}

function disabled(): CliSuppressor {
  const stats: SuppressionStats = { inline: 0, file: 0 };
  return {
    enabled: false,
    path: null,
    entries: [],
    stats,
    scanOptions: () => false,
    count: (suppressed) => countInto(stats, suppressed),
    warnDirectives: () => {},
  };
}

/**
 * Resolves and loads the suppression file for this run.
 *
 * @throws SuppressionFileError when the file is invalid (e.g. an entry
 *         without a reason) and SentriflowConfigError when an explicit
 *         --suppressions path cannot be used. Both map to exit code 2.
 */
export function loadCliSuppressions(options: LoadCliSuppressionsOptions): {
  suppressor: CliSuppressor;
  warnings: string[];
  /** "Using suppressions: <path>" when the file was found automatically. */
  notice?: string;
} {
  if (options.option === false) return { suppressor: disabled(), warnings: [] };

  let path: string | null = null;
  if (typeof options.option === 'string') {
    const validation = validatePath(resolve(options.cwd, options.option), {
      allowedBaseDirs: options.allowedBaseDirs,
      allowedExtensions: ['.json'],
      maxFileSize: MAX_SUPPRESSION_FILE_SIZE,
      mustExist: true,
    });
    if (!validation.valid || !validation.canonicalPath) {
      throw new SentriflowConfigError(
        `Cannot use suppression file '${options.option}': ${validation.error ?? 'invalid path'}`
      );
    }
    path = validation.canonicalPath;
  } else {
    const found = findSuppressionFile(options.cwd);
    path = found ? canonical(found) : null;
    if (path && statSync(path).size > MAX_SUPPRESSION_FILE_SIZE) {
      throw new SentriflowConfigError(
        `Suppression file '${path}' exceeds ${MAX_SUPPRESSION_FILE_SIZE} bytes`
      );
    }
  }

  let entries: SuppressionFileEntry[] = [];
  const warnings: string[] = [];
  let notice: string | undefined;
  if (path) {
    const loaded = loadSuppressionFile(readFileSync(path, 'utf-8'), { now: options.now });
    entries = loaded.entries;
    warnings.push(...loaded.warnings.map((w) => `${w} (${path})`));
    if (typeof options.option !== 'string') {
      const n = entries.length;
      notice = `Using suppressions: ${path} (${n} ${n === 1 ? 'entry' : 'entries'})`;
    }
  }
  const baseDir = path ? dirname(path) : null;

  const stats: SuppressionStats = { inline: 0, file: 0 };
  return {
    suppressor: {
      enabled: true,
      path,
      entries,
      stats,
      scanOptions(filePath) {
        return {
          knownRuleIds: options.knownRuleIds,
          file: entries,
          filePath: baseDir && filePath ? relativeTo(baseDir, filePath) : undefined,
        };
      },
      count: (suppressed) => countInto(stats, suppressed),
      warnDirectives(warnings, filePath) {
        for (const w of warnings) options.onWarning?.(`${filePath ?? '<stdin>'} ${w}`);
      },
    },
    warnings,
    ...(notice !== undefined && { notice }),
  };
}

/**
 * JSON representation of suppressed results: the (optionally enriched)
 * result plus a `suppression` object describing why it was suppressed.
 */
export function suppressedToJson<T extends object>(
  suppressed: SuppressedResult[],
  enrich: (results: RuleResult[]) => T[]
): Array<T & { suppression: Record<string, unknown> }> {
  const enriched = enrich(suppressed.map((s) => s.result));
  return suppressed.map((s, i) => {
    const { kind, source, justification, directive, entry } = s.suppression;
    return {
      ...(enriched[i] as T),
      suppression: {
        kind,
        source,
        justification,
        ...(directive && { directive: `sentriflow-${directive.kind}`, line: directive.line + 1 }),
        ...(entry && { entry }),
      },
    };
  });
}

/**
 * One stderr line when anything was suppressed, in every output format, so
 * suppressions are never silent (JSON and SARIF also list them).
 */
export function formatSuppressionSummary(stats: SuppressionStats): string | undefined {
  const total = stats.inline + stats.file;
  if (total === 0) return undefined;
  return (
    `SentriFlow: ${total} finding${total === 1 ? '' : 's'} suppressed ` +
    `(${stats.inline} by inline comments, ${stats.file} by suppression file); ` +
    'run with --no-suppressions to see all'
  );
}

export function printSuppressionSummary(suppressor: CliSuppressor): void {
  const line = formatSuppressionSummary(suppressor.stats);
  if (line) console.error(line);
}
