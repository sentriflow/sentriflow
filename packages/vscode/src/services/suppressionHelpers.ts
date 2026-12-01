/**
 * Suppression Helper Functions
 *
 * Pure utility functions for suppression management.
 * Extracted to allow unit testing without vscode dependency.
 */

import { dirname, isAbsolute, relative } from 'path';
import type { SuppressionFileEntry } from '@sentriflow/core';

// ============================================================================
// Constants
// ============================================================================

/** Maximum length for line preview text */
export const MAX_PREVIEW_LENGTH = 80;

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Compute content hash for line tracking using djb2 algorithm.
 * This hash is used to identify specific line content across edits.
 *
 * @param line - Line text to hash
 * @returns Hash string in base36
 */
export function contentHash(line: string): string {
  const trimmed = line.trim();
  let hash = 5381;
  for (let i = 0; i < trimmed.length; i++) {
    hash = ((hash << 5) + hash) + trimmed.charCodeAt(i);
  }
  return (hash >>> 0).toString(36);
}

/**
 * Truncate line text for preview display.
 *
 * @param text - Full line text
 * @param maxLength - Maximum length (default 80)
 * @returns Truncated text with ellipsis if needed
 */
export function truncateForPreview(text: string, maxLength: number = MAX_PREVIEW_LENGTH): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return trimmed.slice(0, maxLength - 3) + '...';
}

// ============================================================================
// Shared suppression file helpers (gecko#41)
// ============================================================================

/**
 * Legacy suppression persisted (by versions up to 0.5.x) in VS Code workspaceState only.
 * Kept for reading and one-time migration to the shared suppression file.
 */
export interface LegacySuppression {
  type: 'line' | 'file';
  /** Workspace-relative path */
  filePath: string;
  ruleId: string;
  timestamp: number;
  contentHash?: string;
  lineText?: string;
}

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
 * Converts a legacy workspaceState suppression to a suppression-file entry.
 * Line suppressions become `match` entries on the stored line preview. A
 * truncated preview ("...") is cut back to its last whole word, because
 * `match` does not split words.
 * Returns null when a line suppression has no usable preview text.
 */
export function legacyToFileEntry(
  legacy: LegacySuppression,
  file: string,
  reason: string
): SuppressionFileEntry | null {
  const entry: SuppressionFileEntry = {
    ruleId: legacy.ruleId,
    file,
    reason,
    created: isoDate(new Date(legacy.timestamp)),
  };
  if (legacy.type === 'line') {
    const preview = (legacy.lineText ?? '').trim();
    let match = preview;
    if (preview.endsWith('...')) {
      const cut = preview.slice(0, -3);
      const lastSpace = cut.search(/\s\S*$/);
      match = (lastSpace > 0 ? cut.slice(0, lastSpace) : cut).trimEnd();
    }
    if (!match) return null;
    entry.match = match;
  }
  return entry;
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
