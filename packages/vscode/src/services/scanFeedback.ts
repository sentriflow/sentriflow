/**
 * Scan feedback
 *
 * What the user sees after a scan: a notification and whether the Problems
 * view opens. Only scans the user starts (the scan commands) get feedback;
 * scans that run as a file is opened, edited or saved stay silent.
 *
 * Pure: no `vscode` import, so the decisions are tested with `bun test`.
 */

/** Who started the scan: a scan command, or an open, edit or save event. */
export type ScanTrigger = 'explicit' | 'automatic';

/** What a scan of one document did. */
export type ScanOutcome =
  | { readonly kind: 'scanned'; readonly findings: number; readonly partial?: boolean; readonly parserRecovery?: boolean }
  | { readonly kind: 'undetected'; readonly reason: string }
  | { readonly kind: 'unsupported' | 'noStatements'; readonly reason: string }
  | { readonly kind: 'empty' }
  /** An untitled document: never scanned until it is saved. */
  | { readonly kind: 'unsaved' }
  /** Not a file on disk (a git revision, a virtual workspace): never scanned. */
  | { readonly kind: 'notFile' }
  /** The language is not one SentriFlow scans on its own; scan commands always scan. */
  | { readonly kind: 'skipped' }
  /** A newer scan of the same document replaced this one. */
  | { readonly kind: 'superseded' }
  | { readonly kind: 'failed' };

/** A button on the notification. */
export type FeedbackAction = 'Show' | 'Select Vendor' | 'Show Log';

export interface ScanFeedback {
  readonly message?: {
    readonly level: 'info' | 'warning';
    readonly text: string;
    readonly actions: readonly FeedbackAction[];
  };
  /** Open the Problems view now. */
  readonly revealProblems: boolean;
}

/** Shown when a scan, vendor or language command finds no editor to act on. */
export const SELECTION_DIAGNOSTIC_SOURCE = 'SentriFlow (selection)';

export const NO_EDITOR_TEXT = 'SentriFlow: Open a configuration file first.';

const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? '' : 's'}`;

/** `SentriFlow: 3 findings in edge.cfg`, or `SentriFlow: No findings in edge.cfg`. */
export function findingsText(findings: number, target: string): string {
  return findings === 0
    ? `SentriFlow: No findings in ${target}`
    : `SentriFlow: ${plural(findings, 'finding')} in ${target}`;
}

const SILENT: ScanFeedback = { revealProblems: false };

/**
 * The feedback for a scan of one document (or a selection, `target` naming it).
 * `autoReveal` is the `sentriflow.revealResultsOnScan` setting.
 */
export function scanFeedback(
  trigger: ScanTrigger,
  outcome: ScanOutcome,
  target: string,
  autoReveal: boolean,
): ScanFeedback {
  if (trigger === 'automatic') return SILENT;
  switch (outcome.kind) {
    case 'scanned':
      if (outcome.partial) {
        const reason = outcome.parserRecovery
          ? 'The parser recovered from configuration problems.'
          : 'Junos inheritance is unresolved.';
        return {
          message: {
            level: 'warning',
            text: `SentriFlow: Partial scan of ${target}. ${reason} ${plural(outcome.findings, 'finding')} reported.`,
            actions: ['Show'],
          },
          revealProblems: autoReveal,
        };
      }
      return outcome.findings > 0
        ? {
            message: { level: 'info', text: findingsText(outcome.findings, target), actions: ['Show'] },
            revealProblems: autoReveal,
          }
        : { message: { level: 'info', text: findingsText(0, target), actions: [] }, revealProblems: false };
    case 'undetected':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: Couldn't detect the vendor of ${target} (${outcome.reason}). Choose one to scan it.`,
          actions: ['Select Vendor'],
        },
        revealProblems: false,
      };
    case 'unsupported':
    case 'noStatements':
      return {
        message: { level: 'warning', text: `SentriFlow: Did not analyze ${target}. ${outcome.reason}`, actions: [] },
        revealProblems: false,
      };
    case 'empty':
      return {
        message: { level: 'info', text: `SentriFlow: ${target} is empty. Nothing to scan.`, actions: [] },
        revealProblems: false,
      };
    case 'unsaved':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: Save ${target} as a file (for example .cfg) to scan it.`,
          actions: [],
        },
        revealProblems: false,
      };
    case 'notFile':
      return {
        message: { level: 'warning', text: `SentriFlow: ${target} is not a file on disk, so it is not scanned.`, actions: [] },
        revealProblems: false,
      };
    case 'skipped':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: ${target} was not scanned because of its language. Run "SentriFlow: Set as Network Config" and scan again.`,
          actions: [],
        },
        revealProblems: false,
      };
    case 'superseded':
      return SILENT;
    case 'failed':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: The scan of ${target} failed. Turn on "SentriFlow: Toggle Debug Logging" and scan again to see why.`,
          actions: ['Show Log'],
        },
        revealProblems: false,
      };
  }
}

/** The files an Explorer scan opened, and what became of them. */
export interface BulkScanCounts {
  /** Files assessed, including those with partial analysis. */
  readonly scanned: number;
  /** Scanned files whose rule analysis was partial. */
  readonly partial?: number;
  /** Files affected by parser recovery or unresolved inheritance. */
  readonly parserPartial?: number;
  readonly parserRecovery?: boolean;
  /** Scanned files whose rule evaluation could not complete. */
  readonly evaluationIncomplete?: number;
  /** Findings across the scanned files. */
  readonly findings: number;
  /** Files not scanned because their vendor could not be detected. */
  readonly undetected: number;
  readonly unsupported?: number;
  readonly noStatements?: number;
  /** Files not scanned because they are larger than `sizeLimit` characters. */
  readonly tooLarge: number;
  /** Files whose scan failed with an error (unreadable, for example). */
  readonly failed: number;
}

/**
 * The feedback for an Explorer scan of files and folders. Only scanned files
 * are counted as having findings or none; the others are named apart, and
 * the output channel (Show Log) lists them by path.
 */
export function bulkScanFeedback(counts: BulkScanCounts, sizeLimit: number, autoReveal: boolean): ScanFeedback {
  const {
    scanned, findings, undetected, tooLarge, failed, partial = 0, parserRecovery = false,
    evaluationIncomplete = 0, parserPartial = evaluationIncomplete === 0 ? partial : 0,
    unsupported = 0, noStatements = 0,
  } = counts;
  const notScanned: string[] = [];
  if (undetected > 0) notScanned.push(`${plural(undetected, 'file')} whose vendor could not be detected`);
  if (unsupported > 0) notScanned.push(`${plural(unsupported, 'file')} with an unsupported format`);
  if (noStatements > 0) notScanned.push(`${plural(noStatements, 'file')} with no parsed configuration statements`);
  if (tooLarge > 0) notScanned.push(`${plural(tooLarge, 'file')} over ${sizeLimit.toLocaleString('en-US')} characters`);
  if (failed > 0) notScanned.push(`${plural(failed, 'file')} with an error`);

  const partialReason = parserRecovery ? 'Configuration scope is uncertain' : 'Junos inheritance is unresolved';
  const partialDetails = [
    parserPartial > 0 ? `${partialReason} in ${plural(parserPartial, 'file')}.` : '',
    evaluationIncomplete > 0 ? `Rule evaluation was incomplete in ${plural(evaluationIncomplete, 'file')}.` : '',
  ].filter(Boolean);
  const result = partial > 0
    ? ['Partial scan.', ...partialDetails, `${plural(findings, 'finding')} across ${plural(scanned, 'file')}`].join(' ')
    : findings === 0 ? `No findings in ${plural(scanned, 'file')}` : `${plural(findings, 'finding')} in ${plural(scanned, 'file')}`;
  let text: string;
  if (notScanned.length === 0) text = `SentriFlow: ${result}`;
  else if (scanned === 0) text = `SentriFlow: No file was scanned. Not scanned: ${notScanned.join(', ')}.`;
  else text = `SentriFlow: ${result}. Not scanned: ${notScanned.join(', ')}.`;

  const actions: FeedbackAction[] = [];
  const hasDiagnostics = findings > 0 || partial > 0;
  if (hasDiagnostics) actions.push('Show');
  if (notScanned.length > 0) actions.push('Show Log');
  return {
    message: { level: notScanned.length > 0 || partial > 0 ? 'warning' : 'info', text, actions },
    revealProblems: autoReveal && hasDiagnostics,
  };
}
