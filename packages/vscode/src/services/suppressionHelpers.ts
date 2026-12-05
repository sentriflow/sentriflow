/**
 * Suppression Helper Functions
 *
 * Pure utility functions for suppression management.
 * Extracted to allow unit testing without vscode dependency.
 */

import { dirname, isAbsolute, relative } from 'path';
import type { SuppressionFileEntry } from '@sentriflow/core';

// ============================================================================
// Shared suppression file helpers
// ============================================================================

/**
 * Path of `absFile` relative to the directory holding `suppressionFile`, with
 * `/` separators, or undefined when the file lies outside that directory.
 */
export function relativeToSuppressionFile(
  suppressionFile: string,
  absFile: string
): string | undefined {
  const rel = relative(dirname(suppressionFile), absFile);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return undefined;
  return rel.replace(/\\/g, '/');
}

/** Two entries target the same finding(s). */
export function sameSuppressionEntry(
  a: SuppressionFileEntry,
  b: SuppressionFileEntry
): boolean {
  return (
    a.ruleId.toUpperCase() === b.ruleId.toUpperCase() &&
    a.file === b.file &&
    a.match === b.match &&
    a.line === b.line
  );
}

/** Today's date as YYYY-MM-DD (UTC). */
export function isoDate(date: Date = new Date()): string {
  return date.toISOString().slice(0, 10);
}

/**
 * Suppression-file entry for one finding, as written by the editor's
 * "Suppress this occurrence" action. Records the 1-based line and its trimmed
 * text: the entry applies to the matching line nearest to `line`, so it
 * survives small shifts without also covering identical lines elsewhere.
 */
export function lineSuppressionEntry(
  ruleId: string,
  file: string,
  lineNumber: number,
  lineText: string,
  reason: string,
  now: Date = new Date()
): SuppressionFileEntry {
  const match = lineText.trim();
  return {
    ruleId,
    file,
    line: lineNumber + 1,
    ...(match && { match }),
    reason: reason.trim(),
    created: isoDate(now),
  };
}

/** Suppression-file entry for every finding of a rule in one file. */
export function fileSuppressionEntry(
  ruleId: string,
  file: string,
  reason: string,
  now: Date = new Date()
): SuppressionFileEntry {
  return { ruleId, file, reason: reason.trim(), created: isoDate(now) };
}

/** Rewrites `text` to use CRLF line endings when `like` does (keeps a committed file's endings). */
export function matchLineEndings(text: string, like: string | undefined): string {
  if (!like || !like.includes('\r\n')) return text;
  return text.replace(/\r?\n/g, '\r\n');
}
