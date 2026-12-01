// packages/cli/src/suppressions.ts
//
// CLI glue for inline and file-based suppressions (gecko#41). The matching
// logic lives in @sentriflow/core so the CLI and the VS Code extension agree;
// this module only finds/reads the suppression file and maps paths.

import { existsSync, readFileSync, realpathSync, statSync } from 'fs';
import { dirname, isAbsolute, relative, resolve } from 'path';
import {
  applySuppressions,
  loadSuppressionFile,
  parseInlineDirectives,
  SentriflowConfigError,
  SUPPRESSION_FILE_NAME,
} from '@sentriflow/core';
import type {
  ApplySuppressionsResult,
  ConfigNode,
  RuleResult,
  SuppressedResult,
  SuppressionFileEntry,
  VendorSchema,
} from '@sentriflow/core';
import { validatePath } from './security/pathValidator';

/** Suppression files larger than this are rejected. */
const MAX_SUPPRESSION_FILE_SIZE = 5 * 1024 * 1024;

interface ApplyCliSuppressionsInput {
  /** Raw file text (for inline directives and `match` entries). */
  content: string;
  vendor: VendorSchema;
  /** Path of the scanned file (absolute or CWD-relative); omit for stdin. */
  filePath?: string;
  /** Parsed AST of `content` (directives are only honoured where it has comments). */
  ast?: readonly ConfigNode[];
}

/** Loaded suppression state for one CLI run. */
export interface CliSuppressor {
  /** False with --no-suppressions (and in --ast mode). */
  enabled: boolean;
  /** Canonical path of the suppression file in use, if any. */
  path: string | null;
  entries: SuppressionFileEntry[];
  apply(results: RuleResult[], input: ApplyCliSuppressionsInput): ApplySuppressionsResult;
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

/** Path of `filePath` relative to `baseDir` with `/` separators, or undefined if outside. */
function relativeTo(baseDir: string, filePath: string): string | undefined {
  const rel = relative(baseDir, canonical(filePath));
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return undefined;
  return rel.replace(/\\/g, '/');
}

const DISABLED: CliSuppressor = {
  enabled: false,
  path: null,
  entries: [],
  apply: (results) => ({ kept: results, suppressed: [] }),
};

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
  if (options.option === false) return { suppressor: DISABLED, warnings: [] };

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

  return {
    suppressor: {
      enabled: true,
      path,
      entries,
      apply(results, input) {
        const filePath =
          baseDir && input.filePath ? relativeTo(baseDir, input.filePath) : undefined;
        const inline = parseInlineDirectives(input.content, input.vendor, { ast: input.ast });
        for (const w of inline.warnings) {
          options.onWarning?.(`${input.filePath ?? '<stdin>'} ${w}`);
        }
        return applySuppressions(results, {
          inline,
          file: entries,
          filePath,
          sourceText: input.content,
        });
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
 * Human output omits suppressed findings; this note keeps them from being
 * invisible (JSON and SARIF list them).
 */
export function printSuppressedNote(count: number): void {
  if (count === 0) return;
  console.log(
    `${count} suppressed finding${count === 1 ? '' : 's'} not shown (use -f json or -f sarif to list them)`
  );
}
